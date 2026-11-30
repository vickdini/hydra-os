/* Group FW (wave 13): "installs" a program the way installers do, for the test that each
 * Wine (FreeBSD's and Linux's) sees only its own programs and that menu entries start the
 * right one. Copies itself to C:\Program Files\FWTest\fwlink.exe, writes
 * HKCU\Software\FWTest\Wine = <argument>, and saves a Start Menu shortcut
 * (Programs\FWTest.lnk) with IShellLink: Wine's shell32 then runs winemenubuilder, which
 * writes ~/.local/share/applications/wine/Programs/FWTest.desktop.
 *   fwlink install NAME     the above; prints "FWLINK installed NAME"
 *   fwlink check            prints "FWLINK sees <value or none>"
 *   fwlink                  (as started from the menu) writes %TEMP%\fwlink-started.txt
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <shlobj.h>
#include <objbase.h>
#include <shobjidl.h>
#include <objidl.h>
#include <stdio.h>
#include <string.h>

static int install(const char *name)
{
    char self[MAX_PATH], dir[MAX_PATH], dest[MAX_PATH];
    GetModuleFileNameA(NULL, self, sizeof self);
    if (!SHGetSpecialFolderPathA(NULL, dir, CSIDL_PROGRAM_FILES, TRUE))
        return printf("FWLINK FAIL program files\n"), 1;
    strcat(dir, "\\FWTest");
    CreateDirectoryA(dir, NULL);
    snprintf(dest, sizeof dest, "%s\\fwlink.exe", dir);
    if (!CopyFileA(self, dest, FALSE))
        return printf("FWLINK FAIL copy %lu\n", GetLastError()), 1;
    HKEY k;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\FWTest", 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) != ERROR_SUCCESS)
        return printf("FWLINK FAIL registry\n"), 1;
    RegSetValueExA(k, "Wine", 0, REG_SZ, (const BYTE *)name, (DWORD)strlen(name) + 1);
    RegCloseKey(k);

    CoInitialize(NULL);
    IShellLinkA *sl;
    IPersistFile *pf;
    if (FAILED(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkA, (void **)&sl)))
        return printf("FWLINK FAIL shell link\n"), 1;
    IShellLinkA_SetPath(sl, dest);
    IShellLinkA_SetDescription(sl, "FW test program");
    IShellLinkA_SetWorkingDirectory(sl, dir);
    char progs[MAX_PATH];
    SHGetSpecialFolderPathA(NULL, progs, CSIDL_PROGRAMS, TRUE);
    WCHAR wl[MAX_PATH];
    char lnk[MAX_PATH];
    snprintf(lnk, sizeof lnk, "%s\\FWTest.lnk", progs);
    MultiByteToWideChar(CP_ACP, 0, lnk, -1, wl, MAX_PATH);
    if (FAILED(IShellLinkA_QueryInterface(sl, &IID_IPersistFile, (void **)&pf)) || FAILED(IPersistFile_Save(pf, wl, TRUE)))
        return printf("FWLINK FAIL save link\n"), 1;
    IPersistFile_Release(pf);
    IShellLinkA_Release(sl);
    CoUninitialize();
    printf("FWLINK installed %s at %s\n", name, dest);
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 && !strcmp(argv[1], "install"))
        return install(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "check")) {
        char v[64] = "none";
        DWORD n = sizeof v;
        RegGetValueA(HKEY_CURRENT_USER, "Software\\FWTest", "Wine", RRF_RT_REG_SZ, NULL, v, &n);
        char pf[MAX_PATH];
        SHGetSpecialFolderPathA(NULL, pf, CSIDL_PROGRAM_FILES, FALSE);
        strcat(pf, "\\FWTest\\fwlink.exe");
        printf("FWLINK sees %s, program %s\n", v, GetFileAttributesA(pf) == INVALID_FILE_ATTRIBUTES ? "absent" : "present");
        return 0;
    }
    char tmp[MAX_PATH], path[MAX_PATH + 32];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(path, sizeof path, "%sfwlink-started.txt", tmp);
    FILE *f = fopen(path, "w");
    if (f) {
        char v[64] = "none";
        DWORD n = sizeof v;
        RegGetValueA(HKEY_CURRENT_USER, "Software\\FWTest", "Wine", RRF_RT_REG_SZ, NULL, v, &n);
        fprintf(f, "started from the menu; this prefix is %s\n", v);
        fclose(f);
    }
    MessageBoxA(NULL, "FWTest started", "FWTest", MB_OK);
    return 0;
}
