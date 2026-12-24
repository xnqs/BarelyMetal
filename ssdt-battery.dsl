DefinitionBlock ("ssdt-battery.aml", "SSDT", 2, "ALASKA", "A M I   ", 0x00000001)
{
    External (\_SB, DeviceObj)

    Scope (\_SB)
    {
        Device (ADP1)
        {
            Name (_HID, "ACPI0003")
            Name (_PCL, Package () { \_SB })
            Method (_PSR, 0, NotSerialized)
            {
                Return (0x01)
            }
            Method (_STA, 0, NotSerialized)
            {
                Return (0x0F)
            }
        }

        Device (BAT0)
        {
            Name (_HID, EisaId ("PNP0C0A"))
            Name (_UID, 0x00)
            Name (_PCL, Package () { \_SB })
            Method (_STA, 0, NotSerialized)
            {
                Return (0x1F)
            }
            Method (_BIF, 0, NotSerialized)
            {
                Return (Package (0x0D)
                {
                    0x00000001, // Power Unit: mAh
                    0x00001770, // Design Capacity: 6000 mAh
                    0x00001770, // Last Full Charge Capacity: 6000 mAh
                    0x00000001, // Rechargeable
                    0x000039D0, // Design Voltage: 14800 mV
                    0x00000258, // Warning Capacity: 600 mAh
                    0x0000012C, // Low Capacity: 300 mAh
                    0x0000003C, // Granularity 1
                    0x0000003C, // Granularity 2
                    "A32-K55",  // Model
                    "0001",     // Serial
                    "LION",     // Type
                    "ASUSTeK"   // OEM
                })
            }
            Method (_BST, 0, NotSerialized)
            {
                Return (Package (0x04)
                {
                    0x00000000, // On AC / Full
                    0x00000000, // Present Rate
                    0x00001770, // Remaining Capacity: 6000 mAh
                    0x000039D0  // Present Voltage: 14800 mV
                })
            }
        }
    }
}
