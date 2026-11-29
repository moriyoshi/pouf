/* SPDX-License-Identifier: MIT
 * A UEFI child application which returns without exiting boot services. */
.text
.code64
.global efi_main
efi_main:
    xorl %eax, %eax
    ret
