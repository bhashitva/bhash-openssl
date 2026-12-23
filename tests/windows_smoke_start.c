__declspec(dllimport) _Noreturn void __stdcall ExitProcess(unsigned int status);
int bhash_smoke_main(void);

_Noreturn void bhash_smoke_exit(int status)
{
    ExitProcess((unsigned int)status);
}

_Noreturn void bhash_windows_smoke_start(void)
{
    bhash_smoke_exit(bhash_smoke_main());
}
