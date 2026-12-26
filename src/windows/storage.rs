//! WMI bindings for the storage classes the iSCSI and disk cmdlets wrap (`root\Microsoft\Windows\Storage`),
//! plus starting the initiator service. Thin calls only: the order of steps lives in mount.rs.
//!
//! A `WMIConnection` is not `Send`: each call site connects on its own thread, and the crate joins COM's MTA on
//! first use there.

use std::fmt::Display;
use std::io;
use std::thread;
use std::time::{Duration, Instant};

use crate::iscsi::chap::Chap;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use wmi::{AuthLevel, WMIConnection, quote_and_escape_wql_str};

const STORAGE_NAMESPACE: &str = r"ROOT\Microsoft\Windows\Storage";
const CIMV2_NAMESPACE: &str = r"ROOT\CIMV2";
const LOOPBACK: &str = "127.0.0.1";

/// `MSFT_Disk.PartitionStyle` values.
pub const PARTITION_STYLE_RAW: u16 = 0;
const PARTITION_STYLE_MBR: u16 = 1;
/// The partition types `Get-Partition` reports as `IFS` (NTFS and friends).
const MBR_TYPE_IFS: u16 = 7;
const GPT_TYPE_BASIC_DATA: &str = "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}";
/// `Win32_Service.StartService`: "The service is already running".
const SERVICE_ALREADY_RUNNING: u32 = 10;
const ISCSI_START_TIMEOUT: Duration = Duration::from_secs(15);
const ISCSI_START_STEP: Duration = Duration::from_millis(250);

#[derive(Deserialize)]
#[serde(rename = "MSFT_iSCSITargetPortal")]
pub struct Portal {
    #[serde(rename = "__Path")]
    path: String,
}

#[derive(Deserialize)]
#[serde(rename = "MSFT_iSCSITarget")]
struct Target {
    #[serde(rename = "__Path")]
    path: String,
}

#[derive(Deserialize)]
#[serde(rename = "MSFT_iSCSISession", rename_all = "PascalCase")]
pub struct Session {
    #[serde(rename = "__Path")]
    path: String,
    session_identifier: String,
    target_node_address: Option<String>,
}

impl Session {
    pub fn target(&self) -> Option<&str> {
        self.target_node_address.as_deref()
    }
}

#[derive(Deserialize)]
#[serde(rename = "MSFT_Disk", rename_all = "PascalCase")]
pub struct Disk {
    #[serde(rename = "__Path")]
    path: String,
    pub number: u32,
    pub is_offline: bool,
    pub is_read_only: bool,
    pub partition_style: u16,
}

#[derive(Deserialize)]
#[serde(rename = "MSFT_Partition", rename_all = "PascalCase")]
pub struct Partition {
    #[serde(rename = "__Path")]
    path: String,
    mbr_type: Option<u16>,
    gpt_type: Option<String>,
    access_paths: Option<Vec<String>>,
}

impl Partition {
    pub fn access_paths(&self) -> &[String] {
        self.access_paths.as_deref().unwrap_or_default()
    }
}

#[derive(Deserialize)]
#[serde(rename = "MSFT_Volume", rename_all = "PascalCase")]
pub struct Volume {
    #[serde(rename = "__Path")]
    path: String,
    pub size_remaining: u64,
}

#[derive(Deserialize)]
#[serde(rename = "Win32_Service")]
struct Service {
    #[serde(rename = "__Path")]
    path: String,
    state: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename = "Win32_Service", rename_all = "PascalCase")]
struct ServiceProcess {
    process_id: u32,
}

/// The out-parameters every method here has; the others (`ExtendedStatus`, created objects) are not read.
#[derive(Deserialize)]
struct Outcome {
    #[serde(rename = "ReturnValue")]
    return_value: Option<u32>,
}

/// `MSFT_iSCSITargetPortal.New` returns the created portal alongside `ReturnValue`.
#[derive(Deserialize)]
struct NewOutcome {
    #[serde(rename = "ReturnValue")]
    return_value: Option<u32>,
    #[serde(rename = "CreatedTargetPortal")]
    created_target_portal: Option<CreatedPortal>,
}

#[derive(Deserialize)]
#[serde(rename = "MSFT_iSCSITargetPortal")]
struct CreatedPortal {}

fn return_code(class: &str, method: &str, value: Option<u32>) -> io::Result<u32> {
    value.ok_or_else(|| io::Error::other(format!("{class}.{method}: WMI returned no ReturnValue")))
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct PortalAddress {
    target_portal_address: &'static str,
    target_portal_port_number: u16,
}

impl PortalAddress {
    fn loopback(port: u16) -> Self {
        Self {
            target_portal_address: LOOPBACK,
            target_portal_port_number: port,
        }
    }
}

/// One-way CHAP: the initiator proves the secret to the target. Not persistent, so the secret is not stored.
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ConnectTarget<'a> {
    node_address: &'a str,
    target_portal_address: &'static str,
    target_portal_port_number: u16,
    authentication_type: &'static str,
    chap_username: &'a str,
    chap_secret: &'a str,
    is_persistent: bool,
}

#[derive(Deserialize)]
#[serde(rename = "Win32_Process")]
struct Process {}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct OwnerSid {
    return_value: Option<u32>,
    sid: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct DisconnectSession<'a> {
    session_identifier: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ReadOnly {
    is_read_only: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct InitializeDisk {
    partition_style: u16,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct CreatePartition {
    use_maximum_size: bool,
    mbr_type: u16,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct AccessPathParam<'a> {
    access_path: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct FormatVolume<'a> {
    file_system: &'static str,
    file_system_label: &'a str,
}

fn call_error(class: &str, method: &str, e: impl Display) -> io::Error {
    io::Error::other(format!("{class}.{method}: {e}"))
}

/// A WMI method's `ReturnValue`: 0 is success, anything else fails naming the call.
fn returned(class: &str, method: &str, code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{class}.{method} returned {code}"
        )))
    }
}

/// Partitions `Get-Partition` lists with `Type` `IFS`: MBR type 7 or the GPT basic data type.
fn is_ifs(mbr_type: Option<u16>, gpt_type: Option<&str>) -> bool {
    mbr_type == Some(MBR_TYPE_IFS)
        || gpt_type.is_some_and(|guid| guid.eq_ignore_ascii_case(GPT_TYPE_BASIC_DATA))
}

fn connect(namespace: &str) -> io::Result<WMIConnection> {
    WMIConnection::with_namespace_path(namespace)
        .map_err(|e| io::Error::other(format!("WMI connect {namespace}: {e}")))
}

fn query<T: DeserializeOwned>(wmi: &WMIConnection, wql: &str) -> io::Result<Vec<T>> {
    wmi.raw_query(wql)
        .map_err(|e| io::Error::other(format!("WMI query {wql}: {e}")))
}

/// Calls an instance method (a static one when `path` is the class name) and checks its `ReturnValue`.
fn invoke<Class: DeserializeOwned>(
    wmi: &WMIConnection,
    class: &str,
    path: &str,
    method: &str,
    params: impl Serialize,
) -> io::Result<()> {
    let outcome: Outcome = wmi
        .exec_instance_method::<Class, _>(path, method, params)
        .map_err(|e| call_error(class, method, e))?;
    returned(
        class,
        method,
        return_code(class, method, outcome.return_value)?,
    )
}

/// Starts the Microsoft iSCSI Initiator service and waits until it reports `Running`, because the storage WMI
/// provider fails with a generic error while the service is still starting.
pub fn start_iscsi_service() -> io::Result<()> {
    const CLASS: &str = "Win32_Service";
    const METHOD: &str = "StartService";
    let wmi = connect(CIMV2_NAMESPACE)?;
    let service: Service = query(&wmi, "SELECT * FROM Win32_Service WHERE Name = 'MSiSCSI'")?
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::other("the MSiSCSI service is not installed"))?;
    let outcome: Outcome = wmi
        .exec_instance_method::<Service, _>(&service.path, METHOD, ())
        .map_err(|e| call_error(CLASS, METHOD, e))?;
    let code = return_code(CLASS, METHOD, outcome.return_value)?;
    if code != SERVICE_ALREADY_RUNNING {
        returned(CLASS, METHOD, code)?;
    }
    let deadline = Instant::now() + ISCSI_START_TIMEOUT;
    loop {
        let current: Option<Service> =
            query(&wmi, "SELECT * FROM Win32_Service WHERE Name = 'MSiSCSI'")?
                .into_iter()
                .next();
        let state = current.and_then(|s| s.state).unwrap_or_default();
        if state.eq_ignore_ascii_case("Running") {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other(format!(
                "the MSiSCSI service did not reach Running within {}s (state {state})",
                ISCSI_START_TIMEOUT.as_secs()
            )));
        }
        thread::sleep(ISCSI_START_STEP);
    }
}

/// The process id of the running service `name`; `None` if it is not installed or not running.
pub fn service_process_id(name: &str) -> io::Result<Option<u32>> {
    let wmi = connect(CIMV2_NAMESPACE)?;
    let services: Vec<ServiceProcess> = query(
        &wmi,
        &format!(
            "SELECT ProcessId FROM Win32_Service WHERE Name = {}",
            quote_and_escape_wql_str(name)
        ),
    )?;
    Ok(services
        .first()
        .map(|service| service.process_id)
        .filter(|&pid| pid != 0))
}

/// The user SID that owns process `pid` (`Win32_Process.GetOwnerSid`).
pub fn process_owner_sid(pid: u32) -> io::Result<String> {
    const CLASS: &str = "Win32_Process";
    const METHOD: &str = "GetOwnerSid";
    let wmi = connect(CIMV2_NAMESPACE)?;
    let outcome: OwnerSid = wmi
        .exec_instance_method::<Process, _>(format!("{CLASS}.Handle=\"{pid}\""), METHOD, ())
        .map_err(|e| call_error(CLASS, METHOD, e))?;
    returned(
        CLASS,
        METHOD,
        return_code(CLASS, METHOD, outcome.return_value)?,
    )?;
    outcome
        .sid
        .ok_or_else(|| io::Error::other(format!("{CLASS}.{METHOD}: no Sid for pid {pid}")))
}

/// A connection to the storage namespace, for the calling thread only.
pub struct Storage {
    wmi: WMIConnection,
}

impl Storage {
    pub fn connect() -> io::Result<Self> {
        let wmi = connect(STORAGE_NAMESPACE)?;
        wmi.set_proxy_blanket(AuthLevel::PktPrivacy)
            .map_err(|e| io::Error::other(format!("WMI auth {STORAGE_NAMESPACE}: {e}")))?;
        Ok(Self { wmi })
    }

    fn first<T: DeserializeOwned>(&self, wql: &str) -> io::Result<Option<T>> {
        Ok(query(&self.wmi, wql)?.into_iter().next())
    }

    fn associated<T: DeserializeOwned>(
        &self,
        path: &str,
        association: &str,
        result: &str,
    ) -> io::Result<Vec<T>> {
        query(
            &self.wmi,
            &format!(
                "ASSOCIATORS OF {{{path}}} WHERE AssocClass = {association} ResultClass = {result}"
            ),
        )
    }

    /// The initiator's portal for 127.0.0.1 on `port`, if it has one.
    pub fn portal(&self, port: u16) -> io::Result<Option<Portal>> {
        self.first(&format!(
            "SELECT * FROM MSFT_iSCSITargetPortal WHERE TargetPortalAddress = '{LOOPBACK}' \
             AND TargetPortalPortNumber = {port}"
        ))
    }

    pub fn add_portal(&self, port: u16) -> io::Result<()> {
        const CLASS: &str = "MSFT_iSCSITargetPortal";
        const METHOD: &str = "New";
        let outcome: NewOutcome = self
            .wmi
            .exec_instance_method::<Portal, _>(CLASS, METHOD, PortalAddress::loopback(port))
            .map_err(|e| call_error(CLASS, METHOD, e))?;
        match (outcome.return_value, outcome.created_target_portal) {
            (Some(code), _) => returned(CLASS, METHOD, code),
            (None, Some(_)) => Ok(()),
            (None, None) => Err(io::Error::other(format!(
                "{CLASS}.{METHOD}: WMI returned no ReturnValue and no created portal"
            ))),
        }
    }

    /// Rediscovers the targets behind the portal, as `Update-IscsiTargetPortal`.
    pub fn refresh_portal(&self, portal: &Portal, port: u16) -> io::Result<()> {
        invoke::<Portal>(
            &self.wmi,
            "MSFT_iSCSITargetPortal",
            &portal.path,
            "Update",
            PortalAddress::loopback(port),
        )
    }

    pub fn remove_portal(&self, portal: &Portal, port: u16) -> io::Result<()> {
        invoke::<Portal>(
            &self.wmi,
            "MSFT_iSCSITargetPortal",
            &portal.path,
            "Remove",
            PortalAddress::loopback(port),
        )
    }

    pub fn session(&self, iqn: &str) -> io::Result<Option<Session>> {
        self.first(&format!(
            "SELECT * FROM MSFT_iSCSISession WHERE TargetNodeAddress = {}",
            quote_and_escape_wql_str(iqn)
        ))
    }

    /// Every session of the initiator, other programs' included.
    pub fn sessions(&self) -> io::Result<Vec<Session>> {
        query(&self.wmi, "SELECT * FROM MSFT_iSCSISession")
    }

    pub fn connect_target(&self, iqn: &str, port: u16, chap: &Chap) -> io::Result<()> {
        let class = "MSFT_iSCSITarget";
        let params = ConnectTarget {
            node_address: iqn,
            target_portal_address: LOOPBACK,
            target_portal_port_number: port,
            authentication_type: "ONEWAYCHAP",
            chap_username: &chap.username,
            chap_secret: &chap.secret,
            is_persistent: false,
        };
        invoke::<Target>(&self.wmi, class, class, "Connect", params)
    }

    pub fn disconnect(&self, iqn: &str, session: &Session) -> io::Result<()> {
        let target: Target = self
            .first(&format!(
                "SELECT * FROM MSFT_iSCSITarget WHERE NodeAddress = {}",
                quote_and_escape_wql_str(iqn)
            ))?
            .ok_or_else(|| io::Error::other(format!("no iSCSI target {iqn}")))?;
        let params = DisconnectSession {
            session_identifier: &session.session_identifier,
        };
        invoke::<Target>(
            &self.wmi,
            "MSFT_iSCSITarget",
            &target.path,
            "Disconnect",
            params,
        )
    }

    pub fn disk_of(&self, session: &Session) -> io::Result<Option<Disk>> {
        Ok(self
            .associated(&session.path, "MSFT_iSCSISessionToDisk", "MSFT_Disk")?
            .into_iter()
            .next())
    }

    pub fn online(&self, disk: &Disk) -> io::Result<()> {
        invoke::<Disk>(&self.wmi, "MSFT_Disk", &disk.path, "Online", ())
    }

    /// Flushes and dismounts the disk's volumes.
    pub fn offline(&self, disk: &Disk) -> io::Result<()> {
        invoke::<Disk>(&self.wmi, "MSFT_Disk", &disk.path, "Offline", ())
    }

    pub fn make_writable(&self, disk: &Disk) -> io::Result<()> {
        let params = ReadOnly {
            is_read_only: false,
        };
        invoke::<Disk>(&self.wmi, "MSFT_Disk", &disk.path, "SetAttributes", params)
    }

    pub fn initialize_mbr(&self, disk: &Disk) -> io::Result<()> {
        let params = InitializeDisk {
            partition_style: PARTITION_STYLE_MBR,
        };
        invoke::<Disk>(&self.wmi, "MSFT_Disk", &disk.path, "Initialize", params)
    }

    /// One IFS partition over the whole disk.
    pub fn create_full_partition(&self, disk: &Disk) -> io::Result<()> {
        let params = CreatePartition {
            use_maximum_size: true,
            mbr_type: MBR_TYPE_IFS,
        };
        invoke::<Disk>(
            &self.wmi,
            "MSFT_Disk",
            &disk.path,
            "CreatePartition",
            params,
        )
    }

    /// The disk's first IFS partition.
    pub fn ifs_partition(&self, disk: &Disk) -> io::Result<Option<Partition>> {
        Ok(self
            .associated::<Partition>(&disk.path, "MSFT_DiskToPartition", "MSFT_Partition")?
            .into_iter()
            .find(|part| is_ifs(part.mbr_type, part.gpt_type.as_deref())))
    }

    /// `path` is a drive root (`R:\`) or an empty NTFS folder ending in a backslash.
    pub fn add_access_path(&self, partition: &Partition, path: &str) -> io::Result<()> {
        let params = AccessPathParam { access_path: path };
        invoke::<Partition>(
            &self.wmi,
            "MSFT_Partition",
            &partition.path,
            "AddAccessPath",
            params,
        )
    }

    pub fn remove_access_path(&self, partition: &Partition, path: &str) -> io::Result<()> {
        let params = AccessPathParam { access_path: path };
        invoke::<Partition>(
            &self.wmi,
            "MSFT_Partition",
            &partition.path,
            "RemoveAccessPath",
            params,
        )
    }

    pub fn volume_of(&self, partition: &Partition) -> io::Result<Option<Volume>> {
        Ok(self
            .associated(&partition.path, "MSFT_PartitionToVolume", "MSFT_Volume")?
            .into_iter()
            .next())
    }

    pub fn format_ntfs(&self, volume: &Volume, label: &str) -> io::Result<()> {
        self.format(volume, "NTFS", label)
    }

    pub fn format_exfat(&self, volume: &Volume, label: &str) -> io::Result<()> {
        self.format(volume, "exFAT", label)
    }

    fn format(&self, volume: &Volume, file_system: &'static str, label: &str) -> io::Result<()> {
        let params = FormatVolume {
            file_system,
            file_system_label: label,
        };
        invoke::<Volume>(&self.wmi, "MSFT_Volume", &volume.path, "Format", params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_return_value_is_success() {
        returned("MSFT_Disk", "Online", 0).unwrap();
    }

    #[test]
    fn nonzero_return_value_names_class_method_and_code() {
        let e = returned("MSFT_Disk", "Offline", 40001).unwrap_err();
        assert_eq!(e.to_string(), "MSFT_Disk.Offline returned 40001");
    }

    #[test]
    fn missing_return_value_names_class_method() {
        let e = return_code("MSFT_Disk", "Online", None).unwrap_err();
        assert_eq!(
            e.to_string(),
            "MSFT_Disk.Online: WMI returned no ReturnValue"
        );
    }

    #[test]
    fn ifs_is_mbr_type_7_or_gpt_basic_data() {
        assert!(is_ifs(Some(7), None));
        assert!(!is_ifs(Some(6), None));
        assert!(is_ifs(None, Some("{EBD0A0A2-B9E5-4433-87C0-68B6B72699C7}")));
        assert!(!is_ifs(
            None,
            Some("{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}")
        ));
        assert!(!is_ifs(None, None));
    }

    /// Read-only: the structs above deserialize from this machine's disks, partitions and volumes.
    #[test]
    fn reads_local_disks_partitions_and_volumes() {
        let storage = Storage::connect().unwrap();
        let disks: Vec<Disk> = query(&storage.wmi, "SELECT * FROM MSFT_Disk").unwrap();
        assert!(!disks.is_empty());
        let mut volumes = 0;
        for disk in &disks {
            if let Some(part) = storage.ifs_partition(disk).unwrap()
                && storage.volume_of(&part).unwrap().is_some()
            {
                volumes += 1;
            }
        }
        assert!(volumes > 0, "no IFS partition with a volume on any disk");
    }

    /// Read-only: this test process is owned by the user running it.
    #[test]
    fn reads_the_owner_sid_of_this_process() {
        let sid = process_owner_sid(std::process::id()).unwrap();
        crate::windows::ipc::validate_sid(&sid).unwrap();
        assert!(sid.starts_with("S-1-5-"), "{sid}");
    }

    /// The event log service runs on every Windows; no service has the other name.
    #[test]
    fn k_pid_reads_the_process_id_of_a_running_service() {
        let pid = service_process_id("EventLog").unwrap().unwrap();
        assert_ne!(pid, 0);
        assert_eq!(service_process_id("vvault-test-none").unwrap(), None);
    }

    /// Read-only: an unknown IQN has no session.
    #[test]
    fn no_session_for_an_unknown_target() {
        let storage = Storage::connect().unwrap();
        let session = storage
            .session("iqn.2026-12.invalid:vvault-test-none")
            .unwrap();
        assert!(session.is_none());
    }
}
