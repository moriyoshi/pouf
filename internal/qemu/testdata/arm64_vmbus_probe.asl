/* Diagnostic-only ARM64 VMBus description for QEMU virt with GICv3 PPI 18. */
DefinitionBlock ("", "SSDT", 2, "POUF", "VMBUS", 1)
{
    Scope (\_SB)
    {
        Device (VMBS)
        {
            Name (_HID, "MSFT1000")
            Name (_CID, "VMBus")
            Name (_UID, Zero)
            Name (_STA, 0x0F)
            Name (_CRS, ResourceTemplate ()
            {
                Interrupt (ResourceConsumer, Edge, ActiveHigh, Exclusive, ,, ) { 18 }
            })
        }
    }
}
