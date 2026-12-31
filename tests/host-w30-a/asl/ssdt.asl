/*
 * w30-a: an SSDT loaded after hw.asl's DSDT: External names, a Scope into the DSDT's
 * namespace, top-level code (If with CondRefOf).
 */
DefinitionBlock ("", "SSDT", 2, "HYDRA", "SSDT1", 1)
{
    External (\_SB.PCI0, DeviceObj)
    External (\_SB.PCI0.LPCB.EC0.ECON, IntObj)
    External (\MISS, MethodObj)
    External (\WCNT, IntObj)

    Scope (\_SB.PCI0)
    {
        Device (GFX0)
        {
            Name (_ADR, 0x00020000)
            Method (_STA, 0) { Return (0x0F) }
            Method (_DOS, 1) { Store (Arg0, \WCNT) }
        }
    }

    Name (\HAVM, 0)
    If (CondRefOf (\MISS))
    {
        \HAVM = 1
    }
    Else
    {
        \HAVM = 2
    }

    Method (\CALM, 0)
    {
        Return (MISS (1, 2))
    }
}
