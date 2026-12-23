// Independent supplemental checks. Loads the generated function for repeated API
// tests; startup hook installation and debugger detach are tested separately.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#include <stdint.h>
#include <cstdio>
#include <cstring>
static long calls = 0;
template<class F, class... A> static void expect(F function, int32_t expected, A... args) {
    ++calls;
    int32_t actual = function(args...);
    if (actual != expected) { std::fprintf(stderr, "Wrong result: expected %d, got %d\n", expected, actual); ExitProcess(10); }
}
static void check(FARPROC raw, const char* kind, void* guarded) {
    using U = int32_t (__cdecl*)(uint32_t);
    using II = int32_t (__cdecl*)(int32_t,int32_t);
    using UU = int32_t (__cdecl*)(uint32_t,uint32_t);
    using IU = int32_t (__cdecl*)(int32_t,uint32_t);
    using P = int32_t (__cdecl*)(void*);
    using PI = int32_t (__cdecl*)(void*,int32_t);
    using PU = int32_t (__cdecl*)(void*,uint32_t);
    using PUU = int32_t (__cdecl*)(void*,uint32_t,uint32_t);
    if (!std::strcmp(kind,"allocation")) { auto f=(U)raw; expect(f,-1,0u);expect(f,42,1u);expect(f,42,8192u); }
    else if (!std::strcmp(kind,"export")) { auto f=(P)raw;expect(f,-1,(void*)nullptr);expect(f,-1,(void*)"MenderAbsentExport");expect(f,1,(void*)"GetACP"); }
    else if (!std::strcmp(kind,"lifetime")) { auto f=(II)raw;expect(f,-123,1,-123);expect(f,100,0,100); }
    else if (!std::strcmp(kind,"file")) { auto f=(P)raw;expect(f,-1,(void*)"absent-dir/input");expect(f,-1,(void*)"empty.dat");expect(f,128,(void*)"byte.dat"); }
    else if (!std::strcmp(kind,"utf8")) {
        auto f=(PI)raw;char bad[]={(char)0xc3,'('};char good[]={(char)0xc3,(char)0xa9};
        expect(f,-1,(void*)bad,2);expect(f,233,(void*)good,2);expect(f,-1,(void*)"",0);
        expect(f,-1,(void*)"AAAAAAAAAAAAAAAAA",17);expect(f,-1,(void*)nullptr,1);
    } else if (!std::strcmp(kind,"bounds")) {
        auto f=(PUU)raw;expect(f,-1,guarded,5u,4u);expect(f,10,guarded,4u,4u);
        expect(f,3,guarded,2u,4u);expect(f,0,(void*)nullptr,0u,0u);expect(f,-1,(void*)nullptr,1u,4u);
    } else if (!std::strcmp(kind,"stack")) {
        auto f=(PU)raw;unsigned char label[32];std::memset(label,0x80,sizeof(label));
        expect(f,128,(void*)label,16u);expect(f,-1,(void*)label,17u);expect(f,-1,(void*)label,0u);expect(f,-1,(void*)nullptr,1u);
    } else if (!std::strcmp(kind,"recursion")) { auto f=(U)raw;expect(f,1,0u);expect(f,129,128u);expect(f,-1,129u);expect(f,-1,0xffffffffu); }
    else if (!std::strcmp(kind,"overflow")) {
        auto f=(UU)raw;expect(f,0,0u,9u);expect(f,0,8u,0u);expect(f,4096,1u,4096u);expect(f,4096,1024u,4u);
        expect(f,-1,1025u,4u);expect(f,-1,0xffffffffu,2u);
    } else if (!std::strcmp(kind,"handle")) { auto f=(II)raw;expect(f,-1,0,0);expect(f,0,1,0);expect(f,1,1,1); }
    else if (!std::strcmp(kind,"async")) { auto f=(II)raw;expect(f,-321,1,-321);expect(f,765,0,765); }
    else if (!std::strcmp(kind,"deadlock")) { auto f=(II)raw;expect(f,200,1,100);expect(f,8,0,4); }
    else if (!std::strcmp(kind,"exception")) {
        auto f=(P)raw;expect(f,(-2147483647-1),(void*)"-2147483648");expect(f,2147483647,(void*)"2147483647");
        expect(f,-1,(void*)"2147483648");expect(f,-1,(void*)"-2147483649");expect(f,-1,(void*)"123x");
        expect(f,-1,(void*)"");expect(f,-1,(void*)"-");expect(f,12,(void*)"+12");expect(f,-1,(void*)nullptr);
    } else if (!std::strcmp(kind,"double-free")) { auto f=(IU)raw;expect(f,64,1,64u);expect(f,256,0,256u); }
    else ExitProcess(11);
}
int main(int argc,char**argv) {
    if(argc!=4)return 2;
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);
    HMODULE observer=LoadLibraryA(argv[3]),repair=LoadLibraryA(argv[1]);
    if(!observer||!repair)return 3;
    using Counter=LONG(__cdecl*)(void);
    auto starts=(Counter)GetProcAddress(observer,"ThreadStarts");auto ends=(Counter)GetProcAddress(observer,"ThreadFinishes");
    FARPROC function=GetProcAddress(repair,"MenderRepair");
    if(!starts||!ends||!function)return 4;
    SYSTEM_INFO info;GetSystemInfo(&info);
    BYTE* pages=(BYTE*)VirtualAlloc(nullptr,info.dwPageSize*2,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    if(!pages)return 5;
    DWORD old;if(!VirtualProtect(pages+info.dwPageSize,info.dwPageSize,PAGE_NOACCESS,&old))return 5;
    BYTE* guarded=pages+info.dwPageSize-4;for(int i=0;i<4;++i)guarded[i]=(BYTE)(i+1);
    for(int i=0;i<2;++i){
        HANDLE file=CreateFileA(i?"byte.dat":"empty.dat",GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,0,nullptr);
        if(file==INVALID_HANDLE_VALUE)return 6;
        if(i){BYTE byte=128;DWORD written;if(!WriteFile(file,&byte,1,&written,nullptr)||written!=1)return 6;}
        CloseHandle(file);
    }
    for(int i=0;i<10;++i)check(function,argv[2],guarded);
    calls=0;LONG start=starts(),finish=ends();DWORD before=0,after=0;
    PROCESS_MEMORY_COUNTERS_EX memoryBefore{},memoryAfter{};
    if(!GetProcessHandleCount(GetCurrentProcess(),&before)||
       !GetProcessMemoryInfo(GetCurrentProcess(),(PROCESS_MEMORY_COUNTERS*)&memoryBefore,sizeof(memoryBefore)))return 7;
    for(int i=0;i<100;++i)check(function,argv[2],guarded);
    if(!GetProcessHandleCount(GetCurrentProcess(),&after)||
       !GetProcessMemoryInfo(GetCurrentProcess(),(PROCESS_MEMORY_COUNTERS*)&memoryAfter,sizeof(memoryAfter)))return 7;
    LONG created=starts()-start,exited=ends()-finish;
    long required=!std::strcmp(argv[2],"async")?calls:!std::strcmp(argv[2],"deadlock")?calls*2:0;
    long long growth=(long long)memoryAfter.PrivateUsage-(long long)memoryBefore.PrivateUsage;
    bool okay=after<=before && growth<=65536 && created==exited && (!required || created==required);
    std::printf("{\"passed\":%s,\"calls\":%ld,\"iterations\":100,\"handles_before\":%lu,\"handles_after\":%lu,"
                "\"private_bytes_growth\":%lld,\"threads_started\":%ld,\"threads_finished\":%ld,\"required_threads\":%ld}\n",
                okay?"true":"false",calls,before,after,growth,created,exited,required);
    VirtualFree(pages,0,MEM_RELEASE);FreeLibrary(repair);FreeLibrary(observer);
    return okay?0:12;
}
