/*
 * w30-a: a revision-1 definition block: integers are 32 bits wide.
 */
DefinitionBlock ("", "DSDT", 1, "HYDRA", "REV1", 1)
{
    Method (T32, 0)
    {
        Local0 = 0xFFFFFFFF
        Local0++
        If (Local0 != 0) { Return (1) }
        If (Ones != 0xFFFFFFFF) { Return (2) }
        If (Not (0) != 0xFFFFFFFF) { Return (3) }
        Return (0)
    }
}
