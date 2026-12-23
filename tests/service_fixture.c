#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
__declspec(noinline) __declspec(dllexport) int quotient(int x,int y){return x/y;}
int main(int argc,char **argv) {
    if(argc==3){printf("%d\n",quotient(atoi(argv[1]),atoi(argv[2])));return 0;}
    if(argc!=2)return 2;
    if(!strcmp(argv[1],"--probe")) {
        HANDLE ready=OpenEventW(SYNCHRONIZE,FALSE,L"Local\\MenderFixtureReady");
        if(!ready)return 3;DWORD result=WaitForSingleObject(ready,0);CloseHandle(ready);
        return result==WAIT_OBJECT_0?0:4;
    }
    if(!strcmp(argv[1],"--stop")) {
        HANDLE stop=OpenEventW(EVENT_MODIFY_STATE,FALSE,L"Local\\MenderFixtureStop");
        if(!stop)return 3;SetEvent(stop);CloseHandle(stop);return 0;
    }
    if(strcmp(argv[1],"--service"))return 2;
    if(quotient(42,0)!=0)return 5;
    HANDLE ready=CreateEventW(NULL,TRUE,TRUE,L"Local\\MenderFixtureReady");
    HANDLE stop=CreateEventW(NULL,TRUE,FALSE,L"Local\\MenderFixtureStop");
    if(!ready||!stop)return 6;
    WaitForSingleObject(stop,INFINITE);CloseHandle(ready);CloseHandle(stop);return 0;
}
