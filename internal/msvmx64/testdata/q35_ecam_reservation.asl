/* Q35's fixed ECAM window is consumed by the host bridge, not a PCI BAR.
 * Resource description follows ACPI 6.5 and Intel's firmware guidance:
 * https://cdrdv2-public.intel.com/841300/quark_uefi_firmwarewg_330236_003.pdf
 */
DefinitionBlock ("", "SSDT", 2, "POUF", "Q35ECAM", 1)
{
    Scope (\_SB)
    {
        Device (ECMR)
        {
            Name (_HID, EisaId ("PNP0C02"))
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0xb0000000, 0x10000000)
            })
        }
    }
}
