"""Behavior of manifest queries exposed to Python."""

import struct
import zipfile

from apk_info import APK


def test_libraries_preserve_manifest_order(tmp_path):
    strings = [
        "manifest",
        "application",
        "uses-library",
        "name",
        "http://schemas.android.com/apk/res/android",
        "z.first",
        "a.second",
        "m.third",
    ]
    offsets, data = [], bytearray()
    for value in strings:
        encoded = value.encode()
        offsets.append(len(data))
        data.extend(bytes([len(value), len(encoded)]) + encoded + b"\0")
    data.extend(b"\0" * (-len(data) % 4))
    strings_start = 28 + 4 * len(strings)
    pool = struct.pack(
        "<HHIIIIII", 1, 28, strings_start + len(data), len(strings), 0, 0x100, strings_start, 0
    )
    pool += struct.pack(f"<{len(offsets)}I", *offsets) + data
    none = 0xFFFFFFFF

    def start(name, attribute=b""):
        return struct.pack(
            "<HHIIIIIHHHHHH",
            0x102, 16, 36 + len(attribute), 1, none, none, name,
            20, 20, int(bool(attribute)), 0, 0, 0,
        ) + attribute

    def end(name):
        return struct.pack("<HHIIIII", 0x103, 16, 24, 1, none, none, name)

    nodes = start(0) + start(1)
    for value_index in [5, 6, 7]:
        attribute = struct.pack("<IIIHBBI", 4, 3, value_index, 8, 0, 3, value_index)
        nodes += start(2, attribute) + end(2)
    nodes += end(1) + end(0)
    body = pool + struct.pack("<HHI", 0x180, 8, 8) + nodes
    manifest = struct.pack("<HHI", 3, 8, 8 + len(body)) + body
    path = tmp_path / "libraries.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest)

    assert APK(path).get_libraries() == ["z.first", "a.second", "m.third"]
