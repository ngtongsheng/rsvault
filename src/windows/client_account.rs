//! Which account a pipe client is. No safe call reads the account from the client's token, and the owner of the
//! client's process id is only a claim, as the id may belong to another process by now. So Windows checks the claim: the
//! service makes a pipe that only the claimed account can open, and opens it as the client.

use std::fs::OpenOptions;
use std::io;
use std::os::windows::fs::OpenOptionsExt;

use interprocess::os::windows::named_pipe::{PipeListenerOptions, pipe_mode};

use crate::Error;
use crate::windows::ipc::{self, Client, MEMBER_ACCESS};
use crate::windows::storage;

const GENERIC_READ: u32 = 0x8000_0000;

/// The SID of the account whose token `client` holds. Call it after reading from the client, which impersonation
/// needs.
pub fn confirmed_account(client: &Client) -> Result<String, Error> {
    let refused =
        |why: String| Error::other(format!("cannot confirm which account is asking: {why}"));
    let claimed = client
        .client_process_id()
        .and_then(storage::process_owner_sid)
        .map_err(|e| refused(e.to_string()))?;
    match holds_account(client, &claimed) {
        Ok(()) => Ok(claimed),
        Err(e) => Err(refused(e.to_string())),
    }
}

/// Fails unless the client's token holds the account `sid`. SYSTEM passes for any account.
fn holds_account(client: &Client, sid: &str) -> io::Result<()> {
    ipc::validate_sid(sid).map_err(io::Error::other)?;
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|e| io::Error::other(format!("random pipe name: {e}")))?;
    let path = format!(
        r"\\.\pipe\vvault-account-{:032x}",
        u128::from_le_bytes(random)
    );
    // First instance only, so this fails if the name exists.
    let _probe = PipeListenerOptions::new()
        .path(path.as_str())
        .security_descriptor(Some(ipc::security(&format!(
            "D:P(A;;GA;;;SY)(A;;{MEMBER_ACCESS};;;{sid})"
        ))?))
        .create_duplex::<pipe_mode::Bytes>()?;
    let _as_client = client.impersonate_client()?;
    OpenOptions::new()
        .access_mode(GENERIC_READ)
        .open(&path)
        .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::ipc::Request;
    use crate::windows::ipc::tests::{connected_client, current_user_sid};

    #[test]
    fn rt_10_the_clients_own_account_is_confirmed() {
        let me = current_user_sid().unwrap();
        let (_client_end, server_end) = connected_client("account-own", &Request::Status);
        assert_eq!(confirmed_account(&server_end).unwrap(), me);
        holds_account(&server_end, &me).unwrap();
    }

    #[test]
    fn rt_10_another_account_is_refused() {
        let (_client_end, server_end) = connected_client("account-other", &Request::Status);
        let error = holds_account(&server_end, "S-1-5-21-1-2-3-1001").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(holds_account(&server_end, "WD").is_err());
    }
}
