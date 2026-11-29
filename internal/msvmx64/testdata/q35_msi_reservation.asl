/* Private interrupt bridge diagnostic: reserve its fixed 16 KiB BAR range
 * so guest resource allocation does not assign it to another device.
 * This does not prevent guest writes to the bridge's PCI configuration.
 */
DefinitionBlock ("", "SSDT", 2, "POUF", "Q35MSI", 1)
{
    Scope (\_SB)
    {
        Device (MSIR)
        {
            Name (_HID, EisaId ("PNP0C02"))
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0xf0000000, 0x00004000)
            })
        }
    }
}
