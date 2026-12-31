/*
 * w30-a: a small machine description for the region and method tests: SystemIO,
 * SystemMemory, PCI_Config and EmbeddedControl regions, IndexField and BankField, the
 * sleep methods, a control-method power button on a GPE.
 * Compile: tests/host-w30-a/asl/build.sh (iasl from acpica-tools, in WSL).
 */
DefinitionBlock ("", "DSDT", 2, "HYDRA", "HW", 1)
{
    External (\_SB.NONE.X, IntObj)

    OperationRegion (PMIO, SystemIO, 0x400, 0x80)
    Field (PMIO, WordAcc, NoLock, Preserve)
    {
        PM1S, 16,
        PM1E, 16,
        Offset (0x10),
        , 4,
        TH4, 3,       // bits 4-6 of 0x410, word access with preserve
        Offset (0x20),
        GPS0, 32,
    }
    Field (PMIO, ByteAcc, NoLock, WriteAsOnes)
    {
        Offset (0x30),
        , 2,
        W1S, 2,
    }
    Field (PMIO, ByteAcc, NoLock, WriteAsZeros)
    {
        Offset (0x31),
        , 2,
        W0S, 2,
    }
    Field (PMIO, DWordAcc, NoLock, Preserve)
    {
        Offset (0x42),
        XU, 16,       // straddles two dwords
    }

    OperationRegion (GNVS, SystemMemory, 0x7FF00000, 0x100)
    Field (GNVS, AnyAcc, Lock, Preserve)
    {
        OSYS, 16,
        SLPS, 8,
        WAKC, 8,
        Offset (0x10),
        BIGF, 128,
    }

    OperationRegion (CMS1, SystemIO, 0x70, 2)
    Field (CMS1, ByteAcc, NoLock, Preserve)
    {
        CIDX, 8,
        CDAT, 8,
    }
    IndexField (CIDX, CDAT, ByteAcc, NoLock, Preserve)
    {
        Offset (0x40),
        CM40, 8,
        CM41, 16,
    }

    OperationRegion (BNKR, SystemIO, 0x500, 0x10)
    Field (BNKR, ByteAcc, NoLock, Preserve)
    {
        BSEL, 8,
    }
    BankField (BNKR, BSEL, 2, ByteAcc, NoLock, Preserve)
    {
        Offset (0x4),
        BK2, 8,
    }

    Name (_S0, Package () { 0, 0, 0, 0 })
    Name (_S3, Package () { 5, 5, 0, 0 })
    Name (_S5, Package () { 7, 7, 0, 0 })
    Name (WCNT, 0)

    Method (_PTS, 1)
    {
        SLPS = Arg0
        If (Arg0 == 3)
        {
            \_SB.PCI0.LPCB.GEN1 = 0x0A01
        }
        Store (Arg0, Debug)
    }

    Method (_WAK, 1)
    {
        WCNT++
        WAKC = Arg0
        SLPS = 0
        Notify (\_SB.PWRB, 0x02)
        Return (Package () { 0, 0 })
    }

    Method (_SST, 1) { Store (Arg0, Debug) }

    Scope (\_SB)
    {
        Method (_INI, 0)
        {
            If (\_OSI ("Windows 2013")) { OSYS = 0x07DD }
            If (\_OSI ("Linux")) { OSYS = 0x03E8 }
        }

        Device (PCI0)
        {
            Name (_HID, EisaId ("PNP0A08"))
            Name (_CID, EisaId ("PNP0A03"))
            Name (_BBN, 0)
            Name (_ADR, 0)

            OperationRegion (HBUS, PCI_Config, 0x00, 0x100)
            Field (HBUS, DWordAcc, NoLock, Preserve)
            {
                VID0, 16,
                DID0, 16,
            }

            Device (LPCB)
            {
                Name (_ADR, 0x001F0000)
                OperationRegion (LPC0, PCI_Config, 0x80, 0x80)
                Field (LPC0, AnyAcc, NoLock, Preserve)
                {
                    IOD0, 8,
                    IOD1, 8,
                    Offset (0x04),
                    GEN1, 16,
                }

                Device (EC0)
                {
                    Name (_HID, EisaId ("PNP0C09"))
                    Name (ECON, 0)
                    Method (_REG, 2)
                    {
                        If (Arg0 == 3) { ECON = Arg1 }
                    }
                    OperationRegion (ECOR, EmbeddedControl, 0, 0xFF)
                    Field (ECOR, ByteAcc, Lock, Preserve)
                    {
                        Offset (0x10),
                        BTST, 8,
                        BTRC, 16,
                    }
                    Method (_STA, 0) { Return (0x0F) }
                }
            }

            Device (RP01)
            {
                Name (_ADR, 0x001C0000)
                Device (PXSX)
                {
                    Name (_ADR, 0x00000000)
                    OperationRegion (PXCS, PCI_Config, 0, 0x10)
                    Field (PXCS, AnyAcc, NoLock, Preserve)
                    {
                        PVID, 16,
                    }
                    Method (_STA, 0)
                    {
                        If (PVID == 0xFFFF) { Return (0) }
                        Return (0x0F)
                    }
                }
            }
        }

        Device (PWRB)
        {
            Name (_HID, EisaId ("PNP0C0C"))
            Name (_PRW, Package () { 0x1D, 4 })
            Method (_STA, 0) { Return (0x0B) }
        }

        Device (LID0)
        {
            Name (_HID, EisaId ("PNP0C0D"))
            Method (_LID, 0) { Return (\_SB.PCI0.LPCB.EC0.BTST & 1) }
            Method (_STA, 0)
            {
                If (\_SB.PCI0.LPCB.EC0.ECON) { Return (0x0F) }
                Return (0)
            }
            Device (CHLD)
            {
                Name (_HID, "HYD0001")
                Method (_INI, 0) { WCNT = 0x99 }
            }
        }

        Device (BNK)
        {
            Name (_HID, "HYD0002")
            Method (_STA, 0)
            {
                If (BK2 == 0x22) { Return (0x0F) }
                Return (0)
            }
        }

        Device (PCI1)
        {
            Name (_HID, EisaId ("PNP0A03"))
            Method (_BBN, 0) { Return (\_SB.NONE.X) }   // fails: the bus is not guessed
            Device (DEV1)
            {
                Name (_ADR, 0x00010000)
                OperationRegion (PR1, PCI_Config, 0, 4)
                Field (PR1, AnyAcc, NoLock, Preserve) { PV1, 16 }
            }
        }

        Device (BAD)
        {
            Name (_HID, "HYD0003")
            Method (_STA, 0) { Return (\_SB.NONE.X) }
        }
    }

    Scope (\_GPE)
    {
        Method (_L1D, 0) { Notify (\_SB.PWRB, 0x80) }
        Method (_E05, 0) { Notify (\_SB.LID0, 0x80) }
    }

    Method (RCM, 0) { Return (CM41) }
    Method (WCM, 1) { CM40 = Arg0 }
    Method (RTH, 0) { Return (TH4) }
    Method (WTH, 1) { TH4 = Arg0 }
    Method (WW1, 1) { W1S = Arg0 }
    Method (WW0, 1) { W0S = Arg0 }
    Method (RXU, 0) { Return (XU) }
    Method (WXU, 1) { XU = Arg0 }
    Method (RBIG, 0) { Return (BIGF) }
    Method (RBAT, 0) { Return (\_SB.PCI0.LPCB.EC0.BTRC) }
    Method (RDID, 0) { Return (\_SB.PCI0.DID0) }
    Method (RPV1, 0) { Return (\_SB.PCI1.DEV1.PV1) }
    OperationRegion (UNAL, PCI_Config, 0x06, 4)   // in \: no device, but unaligned dwords
    Field (UNAL, DWordAcc, NoLock, Preserve) { UNA0, 32 }
    Method (WUNA, 1) { UNA0 = Arg0 }
    Method (REC, 1)
    {
        If (Arg0 == 0)
        {
            Notify (\_SB.PWRB, 0x01)
            Return (0)
        }
        Return (REC (Arg0 - 1) + 1)
    }
}
