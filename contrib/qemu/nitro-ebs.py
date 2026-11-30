#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Stage the experimental EBS Identify Controller subset into pinned QEMU."""
import hashlib
from pathlib import Path
import sys

PINS = {
    "hw/nvme/ctrl.c": "8177faf4de0dc5beaa543073c5d5cb4dc8147c2271967742db2c04d792dc5970",
    "hw/nvme/nvme.h": "90fc0c02a74583ee89ec669889fc9fef9ccaecc6de4545f5b0446a4621dd397b",
}

def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("missing or ambiguous NVMe patch anchor: " + old)
    return text.replace(old, new, 1)

def main():
    root = Path(sys.argv[1])
    data = {}
    for name, expected in PINS.items():
        raw = (root / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError("not pristine QEMU 8.2.2: " + name)
        data[name] = raw.decode()
    header = replace_once(data["hw/nvme/nvme.h"],
        "    bool     use_intel_id;", "    bool     use_intel_id;\n    bool     pouf_ebs;")
    ctrl = replace_once(data["hw/nvme/ctrl.c"],
        "    if (n->params.use_intel_id) {\n        pci_config_set_vendor_id",
        "    if (n->params.pouf_ebs) {\n        pci_config_set_vendor_id(pci_conf, 0x1d0f);\n        pci_config_set_device_id(pci_conf, 0x8061);\n        pci_set_word(pci_conf + PCI_SUBSYSTEM_VENDOR_ID, 0x1d0f);\n    } else if (n->params.use_intel_id) {\n        pci_config_set_vendor_id")
    ctrl = replace_once(ctrl,
        '    strpadcpy((char *)id->mn, sizeof(id->mn), "QEMU NVMe Ctrl", \' \');',
        '''    strpadcpy((char *)id->mn, sizeof(id->mn),
              n->params.pouf_ebs ? "Amazon Elastic Block Store" : "QEMU NVMe Ctrl", ' ');
    if (n->params.pouf_ebs) {
        /* The launch-time mapping is a fixed synthetic root attachment. */
        memset(id->vs, ' ', 32);
        memcpy(id->vs, "sda1", 4);
    }''')
    ctrl = replace_once(ctrl, '    DEFINE_PROP_STRING("serial", NvmeCtrl, params.serial),',
        '    DEFINE_PROP_STRING("serial", NvmeCtrl, params.serial),\n    DEFINE_PROP_BOOL("x-pouf-ebs", NvmeCtrl, params.pouf_ebs, false),')
    (root / "hw/nvme/nvme.h").write_text(header)
    (root / "hw/nvme/ctrl.c").write_text(ctrl)

if __name__ == "__main__":
    main()
