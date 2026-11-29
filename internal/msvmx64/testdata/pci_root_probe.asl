/* Test-only PCI root description for the QEMU PC bootstrap experiment.
 * It does not describe interrupt routing, hotplug, or an Azure machine.
 * ACPI PCI root and resource definitions: UEFI ACPI 6.5, section 6.
 */
DefinitionBlock ("", "SSDT", 2, "POUF", "PCIPROBE", 1)
{
    Scope (\_SB)
    {
        Device (PCI0)
        {
            Name (_HID, EisaId ("PNP0A03"))
            Name (_UID, Zero)
            Name (_BBN, Zero)
            Name (_SEG, Zero)
            Name (_CRS, ResourceTemplate ()
            {
                WordBusNumber (ResourceProducer, MinFixed, MaxFixed, PosDecode,
                    0, 0, 0xff, 0, 0x100)
                DWordMemory (ResourceProducer, PosDecode, MinFixed, MaxFixed,
                    NonCacheable, ReadWrite, 0, 0xc0000000, 0xfebfffff, 0, 0x3ec00000)
                DWordIO (ResourceProducer, MinFixed, MaxFixed, PosDecode,
                    EntireRange, 0, 0, 0xffff, 0, 0x10000)
            })
        }
    }
}
