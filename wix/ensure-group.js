// Immediate MSI custom action (run before InstallServices) for rsvault.
// Creates the local group "rsvault Users" if absent and stores its SID in the RSVAULT_GROUP_SID
// property used by ServiceInstall Arguments. The deferred setup.ps1 action verifies the group,
// adds the installing user and sets the marker ACL.
var RSVAULT_GROUP_NAME = "rsvault Users";

function findLocalGroup(computer, name) {
    var wanted = name.toLowerCase();
    var children = new Enumerator(computer);
    for (; !children.atEnd(); children.moveNext()) {
        var child = children.item();
        if (child.Class == "Group" && child.Name.toLowerCase() == wanted) {
            return child;
        }
    }
    return null;
}

function sidBytesToString(raw) {
    var bytes = new VBArray(raw).toArray();
    if (bytes.length < 8 || bytes[0] != 1) {
        throw new Error("invalid group SID bytes");
    }
    var count = bytes[1];
    if (count < 1 || count > 15 || bytes.length != 8 + 4 * count) {
        throw new Error("invalid group SID structure");
    }
    var authority = 0;
    for (var i = 2; i < 8; i++) {
        authority = authority * 256 + bytes[i];
    }
    var sid = "S-1-" + authority.toString();
    for (var j = 0; j < count; j++) {
        var offset = 8 + 4 * j;
        var sub = bytes[offset] +
            bytes[offset + 1] * 256 +
            bytes[offset + 2] * 65536 +
            bytes[offset + 3] * 16777216;
        sid += "-" + sub.toString();
    }
    return sid;
}

function EnsureVaultGroup() {
    try {
        var computerName = Session.Property("ComputerName");
        if (!computerName) {
            throw new Error("ComputerName property is missing");
        }
        var computer = GetObject("WinNT://" + computerName + ",computer");
        var group = findLocalGroup(computer, RSVAULT_GROUP_NAME);
        if (group == null) {
            var created = computer.Create("group", RSVAULT_GROUP_NAME);
            created.SetInfo();
            group = findLocalGroup(computer, RSVAULT_GROUP_NAME);
            if (group == null) {
                throw new Error("group creation did not persist");
            }
        }
        var sid = sidBytesToString(group.Get("objectSid"));
        if (!/^S-1-\d{1,10}(?:-\d{1,10}){1,15}$/.test(sid)) {
            throw new Error("resolved group SID is malformed");
        }
        Session.Property("RSVAULT_GROUP_SID") = sid;
    } catch (e) {
        // Type 5 script custom actions always report success; the deferred setup action
        // re-checks the group and SID and fails the install if this did not set the property.
        try {
            Session.Property("RSVAULT_GROUP_SID") = "";
            Session.Message(0x01000000, "rsvault group setup failed: " + e.message);
        } catch (ignored) {
        }
    }
}
