/*
 * w30-a: the interpreter's operator tests. Each method Txx returns 0 when every check in
 * it holds, else the number of the first check that failed.
 * Compile: tests/host-w30-a/asl/build.sh (iasl from acpica-tools, in WSL).
 */
DefinitionBlock ("", "DSDT", 2, "HYDRA", "OPS", 1)
{
    Name (INT1, 0x1234)
    Name (STR1, "Hydra")
    Name (BUF1, Buffer (4) { 1, 2, 3, 4 })
    Name (PKG1, Package () { 1, "two", Buffer () { 3 }, Package () { 4, 5 } })
    Name (CNT, 0)

    Method (T01, 0) // arithmetic
    {
        If (Add (2, 3) != 5) { Return (1) }
        If (Subtract (2, 3) != 0xFFFFFFFFFFFFFFFF) { Return (2) }
        If (Multiply (6, 7) != 42) { Return (3) }
        Divide (17, 5, Local0, Local1)
        If (Local0 != 2) { Return (4) }
        If (Local1 != 3) { Return (5) }
        If (Mod (17, 5) != 2) { Return (6) }
        If (ShiftLeft (1, 4) != 16) { Return (7) }
        If (ShiftRight (0x100, 4) != 16) { Return (8) }
        If (And (0xF0, 0x3C) != 0x30) { Return (9) }
        If (Or (0xF0, 0x0F) != 0xFF) { Return (10) }
        If (XOr (0xFF, 0x0F) != 0xF0) { Return (11) }
        If (Not (0) != Ones) { Return (12) }
        If (NAnd (0xFF, 0x0F) != 0xFFFFFFFFFFFFFFF0) { Return (13) }
        If (NOr (0, 0) != Ones) { Return (14) }
        If (FindSetLeftBit (0x80) != 8) { Return (15) }
        If (FindSetRightBit (0x80) != 8) { Return (16) }
        If (FindSetLeftBit (0) != 0) { Return (17) }
        Local2 = 5
        Local2++
        Local2 += 10
        If (Local2 != 16) { Return (18) }
        Local2--
        If (Local2 != 15) { Return (19) }
        Local7 = 0x1234
        If (FromBCD (Local7) != 1234) { Return (20) }
        Local7 = 1234
        If (ToBCD (Local7) != 0x1234) { Return (21) }
        Local3 = 0xFFFFFFFFFFFFFFFF
        Local3++
        If (Local3 != 0) { Return (22) }
        Return (0)
    }

    Method (T02, 0) // logic and comparisons
    {
        If (!LEqual (1, 1)) { Return (1) }
        If (LNotEqual (1, 1)) { Return (2) }
        If (!LGreater (2, 1)) { Return (3) }
        If (!LLess (1, 2)) { Return (4) }
        If (!LGreaterEqual (2, 2)) { Return (5) }
        If (!LLessEqual (2, 2)) { Return (6) }
        If (!LAnd (1, 2)) { Return (7) }
        If (LAnd (1, 0)) { Return (8) }
        If (!LOr (0, 3)) { Return (9) }
        If (!LNot (0)) { Return (10) }
        If (LEqual (1, 1) != Ones) { Return (11) }
        If (STR1 != "Hydra") { Return (12) }
        If (!(STR1 < "Hydrb")) { Return (13) }
        If (BUF1 != Buffer () { 1, 2, 3, 4 }) { Return (14) }
        Return (0)
    }

    Method (T03, 0) // control flow
    {
        Local0 = 0
        Local1 = 0
        While (Local0 < 10)
        {
            Local0++
            If (Local0 == 3) { Continue }
            If (Local0 == 8) { Break }
            Local1 += Local0
        }
        // 1+2+4+5+6+7 = 25
        If (Local1 != 25) { Return (1) }
        If (Local0 != 8) { Return (2) }
        If (0) { Return (3) } Else { Local2 = 7 }
        If (Local2 != 7) { Return (4) }
        If (1) { Local2 = 8 } ElseIf (1) { Local2 = 9 } Else { Local2 = 10 }
        If (Local2 != 8) { Return (5) }
        Switch (ToInteger (Local2))
        {
            Case (7) { Local3 = 1 }
            Case (Package () { 8, 9 }) { Local3 = 2 }
            Default { Local3 = 3 }
        }
        If (Local3 != 2) { Return (6) }
        Return (0)
    }

    Method (FACT, 1)
    {
        If (Arg0 <= 1) { Return (1) }
        Return (Arg0 * FACT (Arg0 - 1))
    }

    Method (SETA, 1) { Arg0 = 0x55 }

    Method (T04, 0) // calls, arguments, references
    {
        If (FACT (10) != 3628800) { Return (1) }
        Local0 = 1
        SETA (RefOf (Local0))
        If (Local0 != 0x55) { Return (2) }
        SETA (RefOf (CNT))
        If (CNT != 0x55) { Return (3) }
        Local1 = RefOf (INT1)
        If (DerefOf (Local1) != 0x1234) { Return (4) }
        If (!CondRefOf (\INT1)) { Return (5) }
        If (CondRefOf (\NOPE)) { Return (6) }
        If (CondRefOf (\INT1, Local2))
        {
            If (DerefOf (Local2) != 0x1234) { Return (7) }
        }
        If (ObjectType (INT1) != 1) { Return (8) }
        If (ObjectType (STR1) != 2) { Return (9) }
        If (ObjectType (BUF1) != 3) { Return (10) }
        If (ObjectType (PKG1) != 4) { Return (11) }
        If (ObjectType (FACT) != 8) { Return (12) }
        Return (0)
    }

    Method (T05, 0) // packages, buffers, strings
    {
        If (SizeOf (PKG1) != 4) { Return (1) }
        If (DerefOf (PKG1 [0]) != 1) { Return (2) }
        If (DerefOf (PKG1 [1]) != "two") { Return (3) }
        Local0 = DerefOf (PKG1 [3])
        If (DerefOf (Local0 [1]) != 5) { Return (4) }
        BUF1 [2] = 0x33
        If (DerefOf (BUF1 [2]) != 0x33) { Return (5) }
        CreateWordField (BUF1, 1, WRD1)
        If (WRD1 != 0x3302) { Return (6) }
        WRD1 = 0xBEEF
        If (DerefOf (BUF1 [1]) != 0xEF) { Return (7) }
        If (DerefOf (BUF1 [2]) != 0xBE) { Return (8) }
        CreateBitField (BUF1, 0, BIT0)
        If (BIT0 != 1) { Return (9) }
        CreateField (BUF1, 4, 8, FLD8)
        FLD8 = 0xA5
        // byte 0 = 0x51 (low nibble 1 kept, 5 in the high nibble), byte 1 low nibble = 0xA
        If (DerefOf (BUF1 [0]) != 0x51) { Return (10) }
        Local1 = "ab"
        Local1 = Concatenate (Local1, "cd")
        If (Local1 != "abcd") { Return (11) }
        Local2 = Concatenate (Buffer () { 1 }, Buffer () { 2, 3 })
        If (SizeOf (Local2) != 3) { Return (12) }
        Local7 = 0x1F
        If (ToHexString (Local7) != "000000000000001F") { Return (13) }
        Local7 = 123
        If (ToDecimalString (Local7) != "123") { Return (14) }
        Local7 = "0x20"
        If (ToInteger (Local7) != 0x20) { Return (15) }
        Local7 = "42"
        If (ToInteger (Local7) != 42) { Return (16) }
        If (ToString (Buffer () { 0x41, 0x42, 0, 0x43 }, Ones) != "AB") { Return (17) }
        Local7 = "Hydra OS"
        If (Mid (Local7, 6, 2) != "OS") { Return (18) }
        If (Match (Package () { 1, 5, 9 }, MEQ, 5, MTR, 0, 0) != 1) { Return (19) }
        If (Match (Package () { 1, 5, 9 }, MGT, 5, MLT, 10, 0) != 2) { Return (20) }
        If (Match (Package () { 1, 5, 9 }, MEQ, 7, MTR, 0, 0) != Ones) { Return (21) }
        Local3 = Package (3) {}
        Local3 [1] = 7
        If (DerefOf (Local3 [1]) != 7) { Return (22) }
        Local4 = Buffer (8) {}
        If (SizeOf (Local4) != 8) { Return (23) }
        Local5 = ToBuffer (0x0102)
        If (SizeOf (Local5) != 8) { Return (24) }
        Name (TMP1, 3)
        If (TMP1 != 3) { Return (25) }
        Store ("12", Local6)
        If (Local6 + 1 != 0x13) { Return (26) }
        Return (0)
    }

    Method (T06, 0) // _OSI and the predefined names
    {
        If (!\_OSI ("Windows 2015")) { Return (1) }
        If (\_OSI ("Linux")) { Return (2) }
        If (\_OSI ("Darwin")) { Return (3) }
        If (\_REV != 2) { Return (4) }
        If (\_OS != "Microsoft Windows NT") { Return (5) }
        If (!\_OSI ("3.0 Thermal Model")) { Return (6) }
        Return (0)
    }

    Mutex (MTX1, 0)
    Event (EVT1)
    Method (T07, 0, Serialized) // sync objects (no-ops) and named temporaries
    {
        If (Acquire (MTX1, 0xFFFF)) { Return (1) }
        Release (MTX1)
        Signal (EVT1)
        If (Wait (EVT1, 10)) { Return (2) }
        If (!Wait (EVT1, 10)) { Return (3) }
        Name (TEMP, 5)
        Return (0)
    }

    Method (T08, 0) // the named temporary of T07 is gone after it returned
    {
        If (CondRefOf (\T07.TEMP)) { Return (1) }
        Return (0)
    }

    Method (LOOP, 0) { While (1) { Noop } }
    Method (DEEP, 1) { Return (DEEP (Arg0 + 1)) }

    Scope (\_SB)
    {
        Name (VAL, 0x10)
        Device (DEV1)
        {
            Name (_HID, EisaId ("PNP0C0C"))
            Method (GET, 0) { Return (VAL) }   // found by the upward search
            Method (UP, 0) { Return (^^VAL) }
        }
        Alias (DEV1, ALI1)
    }

    Method (T09, 0) // name resolution
    {
        If (\_SB.DEV1.GET () != 0x10) { Return (1) }
        If (\_SB.DEV1.UP () != 0x10) { Return (2) }
        If (\_SB.ALI1.GET () != 0x10) { Return (3) }
        If (ObjectType (\_SB.DEV1) != 6) { Return (4) }
        Return (0)
    }

    Method (T10, 0) // 64-bit integers in a revision-2 table
    {
        Local0 = 0x123456789ABCDEF0
        If ((Local0 >> 32) != 0x12345678) { Return (1) }
        Return (0)
    }

    Name (PKG2, Package () { 1, 2, 3 })
    Method (T11, 0) // a package stored into its own element (no double borrow)
    {
        Store (PKG2, Index (PKG2, 0))
        Local0 = DerefOf (PKG2 [0])
        If (SizeOf (Local0) != 3) { Return (1) }
        Local1 = Package () { 7 }
        Local1 [0] = Local1
        If (SizeOf (DerefOf (Local1 [0])) != 1) { Return (2) }
        Return (0)
    }

    Method (GROW, 0) // a buffer that doubles until the size bound stops it
    {
        Local0 = Buffer (1024) {}
        While (1) { Local0 = Concatenate (Local0, Local0) }
    }

    Method (NST2, 0) // the same through Store into an element
    {
        Local0 = Package () { 0 }
        While (1)
        {
            Local1 = Package () { 0 }
            Local1 [0] = Local0
            Local0 = Local1
        }
    }

    Method (BIGF, 0) // CreateField with a bit index and length that wrap around
    {
        Local0 = Buffer (8) {}
        CreateField (Local0, 0xFFFFFFFFFFFFFFF0, 0x20, FLDX)
        Return (FLDX)
    }

    Method (BIGW, 0) // CreateDWordField with a byte index whose bit index wraps
    {
        Local0 = Buffer (8) {}
        CreateDWordField (Local0, 0x2000000000000001, DWX)
        Return (DWX)
    }

    Method (HEXB, 0) // a buffer whose text would pass the size bound
    {
        Local0 = Buffer (0x80000) {}
        Return (ToHexString (Local0))
    }
}
