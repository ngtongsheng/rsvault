"""Changes one thing in an exFAT disk with a partition table. Usage: hostile-disk.py <disk> <new disk> <case>"""
import struct
import sys

source, target, case = sys.argv[1:]
disk = bytearray(open(source, "rb").read(32 << 20))
start = struct.unpack_from("<I", disk, 454)[0] * 512
fat_at, fat_len, heap_at, clusters, root = struct.unpack_from("<5I", disk, start + 80)
cluster_size = 1 << (disk[start + 108] + disk[start + 109])


def put(at, form, *values):
    struct.pack_into(form, disk, at, *values)


def boot(offset, form, *values):
    """Changes both boot sectors and makes their checksums right."""
    for region in (start, start + 12 * 512):
        put(region + offset, form, *values)
        total = 0
        for i in range(11 * 512):
            if i not in (106, 107, 112):
                total = ((total >> 1) | (total << 31)) + disk[region + i] & 0xFFFFFFFF
        put(region + 11 * 512, "<128I", *[total] * 128)


def fat(cluster, value):
    put(start + fat_at * 512 + 4 * cluster, "<I", value)


def cluster_offset(cluster):
    return start + heap_at * 512 + (cluster - 2) * cluster_size


def entries(kind):
    at = cluster_offset(root)
    return [i for i in range(at, at + cluster_size, 32) if disk[i] == kind]


def entry_set(name):
    """The entries of the file `name` in the first folder."""
    for at in entries(0x85):
        size = (disk[at + 1] + 1) * 32
        text = b"".join(disk[i + 2 : i + 32] for i in range(at + 64, at + size, 32))
        if text.decode("utf-16-le").rstrip("\0") == name:
            return at, size
    sys.exit(f"no {name} on the disk")


def seal(at, size):
    total = 0
    for i in range(size):
        if i not in (2, 3):
            total = ((total >> 1) | (total << 15)) + disk[at + i] & 0xFFFF
    put(at + 2, "<H", total)


def rename(name, new):
    """A new name of the same length. Its hash stays wrong, as only a search looks at it."""
    at, size = entry_set(name)
    disk[at + 66 : at + 66 + 2 * len(new)] = new.encode("utf-16-le")
    seal(at, size)


def chain(name, length, links):
    """Gives a file a length and a chain in the FAT."""
    at, size = entry_set(name)
    first = struct.unpack_from("<I", disk, at + 32 + 20)[0]
    disk[at + 33] = 1
    put(at + 32 + 8, "<Q", length)
    put(at + 32 + 24, "<Q", length)
    seal(at, size)
    for cluster, following in links(first):
        fat(cluster, following)


def label(text):
    at = entries(0x83)[0]
    disk[at + 1] = len(text)
    disk[at + 2 : at + 24] = text.encode("utf-16-le").ljust(22, b"\0")


cases = {
    "control": lambda: None,
    "second partition": lambda: put(462, "<4B4B2I", 0, 0, 0, 0, 7, 0, 0, 0, 60000, 1000),
    "partition type FAT32": lambda: put(450, "B", 0x0C),
    "partition type GPT": lambda: put(450, "B", 0xEE),
    "partition longer than the disk": lambda: put(458, "<I", 0xFFFFFFFF),
    "partition at sector 0": lambda: put(454, "<I", 0),
    "volume longer than the partition": lambda: boot(72, "<Q", 1 << 40),
    "more clusters than fit": lambda: boot(92, "<I", 0xFFFFFFF0),
    "FAT outside": lambda: boot(80, "<I", 0xFFFFFF00),
    "first folder outside": lambda: boot(96, "<I", 0xFFFFFF00),
    "sector size shift 255": lambda: boot(108, "B", 255),
    "cluster size shift 255": lambda: boot(109, "B", 255),
    "bitmap outside": lambda: put(entries(0x81)[0] + 20, "<IQ", 0xFFFFFF00, 1 << 60),
    "upcase table of 2^60 bytes": lambda: put(entries(0x82)[0] + 24, "<Q", 1 << 60),
    "label with ../": lambda: label("../../../x"),
    "label with a line break": lambda: label("a\nb \x01\x7f'\"$"),
    "names with .. and /": lambda: (rename("aa", ".."), rename("a-b-c", "a/../"), rename("dd-ee", "../../"[:5])),
    "file chain that loops": lambda: chain("loop", 8 << 20, lambda c: [(c, c)]),
    "file longer than the disk": lambda: chain("loop", 1 << 50, lambda c: [(c, 0xFFFFFFFF)]),
    "file chain that leaves the disk": lambda: chain("loop", 1 << 20, lambda c: [(c, 0xFFFFFF00)]),
    "first folder that loops": lambda: (fat(root, root), fill_folder()),
    "first folder that loops, not closed properly": lambda: (fat(root, root), fill_folder(), dirty()),
    "file chain that loops, not closed properly": lambda: (chain("loop", 8 << 20, lambda c: [(c, c)]), dirty()),
}


def dirty():
    put(start + 106, "<H", 2)


def fill_folder():
    """Deleted entries in place of the end mark, so that a reader goes on to the next cluster."""
    for i in range(cluster_offset(root), cluster_offset(root) + cluster_size, 32):
        if disk[i] == 0:
            disk[i] = 0x05


if case == "list":
    print("\n".join(cases))
else:
    cases[case]()
    open(target, "wb").write(disk)
