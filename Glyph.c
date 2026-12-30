#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <securitybaseapi.h>
#include <sddl.h> 
#include <AclAPI.h>
#include <iphlpapi.h>
#include "capstone/capstone.h"
#include "intrin.h"
#include <immintrin.h>
#include <IPTypes.h>
#include <d3dkmthk.h>
#include <setupapi.h>


//#include "starmusic.h"

#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)

#define model "qwen2.5-coder-1.5b-instruct-generic-gpu:4"               // will need to put your model name
#define portNum 57729                                                   // port number cmd: (foundry server status)
#define portchar "57729"

#pragma comment(lib, "Iphlpapi.lib")
#pragma comment(lib, "User32.lib")
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Psapi.lib")
#pragma comment(lib, "Shell32.lib")
#pragma comment(lib, "capstone.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "Gdi32.lib")
#pragma comment(linker, "/alternatename:patch=patchFallback")

extern void* patch();
int patchFallback() { return 1; }; // Return 1 if fallback is called, means pebPatch.obj was not linked

CONTEXT context;

#define IOCTL_GET_MODULES CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct KernelModules {
    char name[64];
    UINT64 address;
} KernelModules;

int kernModules() {

    HANDLE h = CreateFileW(L"\\\\.\\Glyph", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);

    if (h == INVALID_HANDLE_VALUE) {
        printf("Failed to open driver %u\n", mygetlasterror());
        return 1;
    }

    KernelModules* km = malloc(180 * sizeof(KernelModules));  // Max of 128

    unsigned long res = 0;
    DeviceIoControl(h, IOCTL_GET_MODULES, 0, 0, km, 180 * sizeof(KernelModules), &res, 0);

    for (int i=0; i < 180; i++) {
        printf("%s - 0x%p\n", km[i].name, km[i].address);
    }

    printf("res %lu\n", res);

    free(km);

}

#define IOCTL_GET_SECTIONS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
typedef struct outSection {
    char name[32];
    UINT64 address;
    ULONG size;
} outSection;

outSection* getKernelSections() {

    HANDLE h = CreateFileW(L"\\\\.\\Glyph", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);

    if (h == INVALID_HANDLE_VALUE) {
        printf("Failed to open driver %u\n", mygetlasterror());
        return 1;
    }

    outSection* in = malloc(15 * sizeof(outSection));
    unsigned long ret = 0;
    DeviceIoControl(h, IOCTL_GET_SECTIONS, 0, 0, in, 15 * sizeof(outSection), &ret, 0);

    return in;

}

// struct going into kernel
typedef struct SEND {
        UINT64 address;
        HANDLE id;
        SIZE_T size;
} SEND;

// ring 3 reads from ring 0
#define IOCTL_MY_QUERY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
int kernelRead(HANDLE procNum, void* address, unsigned char* out, SIZE_T size) {

    HANDLE h = CreateFileW(L"\\\\.\\Glyph", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);

    if (h == INVALID_HANDLE_VALUE) {
        printf("Failed to open driver %u\n", mygetlasterror());
        return 1;
    }

    SEND* send = malloc(1*sizeof(SEND));   

    send->address = address;
    send->id = procNum;
    send->size = size;

    //printf("in: 0x%p %p %lu\n", (UINT64)send->address, send->id, send->size);

    int ret = 0;
    DeviceIoControl(h, IOCTL_MY_QUERY, send, sizeof(SEND), out, send->size, &ret, NULL);

    free(send);
    CloseHandle(h);
    return 0;
}

// ring 0 reads
#define IOCTL_READ_BASE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
int KkernelRead(void* address, int Size) {

    HANDLE h = CreateFileW(L"\\\\.\\Glyph", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);

    if (h == INVALID_HANDLE_VALUE) {
        printf("Failed to open driver %u\n", mygetlasterror());
        return 1;
    }

    SEND* send = malloc(1*sizeof(SEND));   

    send->address = address;
    send->size = Size;

    unsigned char* out = malloc(Size);
    int ret = 0;
    DeviceIoControl(h, IOCTL_READ_BASE, send, sizeof(SEND), out, Size, &ret, 0);

    printf("ret: %lu\n", ret);

    for (int i=0; i < Size; i++) {
        printf("%02X ", out[i]);
    }

    // temp
    unsigned char SSDTENTRYDELIMETER[] = {0x0F, 0x01, 0xF8, 0x49, 0x89, 0xCA};

    int found = 0;
    for (int i=0; i < Size; i++) {

            if (out[i] != SSDTENTRYDELIMETER[0]) continue;
            if (out[i+1] != SSDTENTRYDELIMETER[1]) continue;
            if (out[i+2] != SSDTENTRYDELIMETER[2]) continue;
            // if (out[i+3] != SSDTENTRYDELIMETER[3]) continue;
            // if (out[i+4] != SSDTENTRYDELIMETER[4]) continue;
            // if (out[i+5] != SSDTENTRYDELIMETER[5]) continue;

            printf("KiSystemCall64 found at 0x%p in the .text at RVA %p follow call\n", out + i, (DWORD)((out + i) - out));

            for (int z=0; z < 30; z++) {
                printf("%02X ", out[i+z]);
            }
            printf("\n");


    }
    //

    free(out);
    return 0;
}

// Hash map to make import search 0(1) in the !grid command
typedef struct ENTRY {
    UINT64 address;
    int offset;
    unsigned char key[64];
} ENTRY;

typedef struct HashMapEntry {
    ENTRY entry[1028];
    int currentEntry;
} HashMapEntry;

typedef struct HASHMAP {
    HashMapEntry entry[10];
} HASHMAP;

unsigned int hash(unsigned char* key) {
    unsigned long int value = 0;
    unsigned int key_len = strlen(key);

    for (int i=0; i < key_len; ++i) {
        value = i * 32 + key[i];
    }

    return value % 10;
}

int insert(HASHMAP* map, unsigned char* key, int offset, UINT64 addr) {

    unsigned long res = hash(key);
    int current = map->entry[res].currentEntry;
    map->entry[res].currentEntry++;
    
    strncpy(map->entry[res].entry[current].key, key, 64);
    map->entry[res].entry[current].offset = offset;
    map->entry[res].entry[current].address = addr;
    return 0;
}

ENTRY* read(HASHMAP* map, unsigned char* key) {

    unsigned long res = hash(key);
    for (int i=0; i < 100; i++) {

    if (map->entry[res].entry[i].address == 00) break;

    if (mystrcmp(map->entry[res].entry[i].key, key) == 0) {
    return &map->entry[res].entry[i];
    }

    }

    return 0;
}

typedef struct {
    int isActive;
    char name[25];
    void* hMod;
} packEntry;

typedef struct {
    packEntry entry[8];
} EnabledPacks;
EnabledPacks* packs;

BOOL clipSniper = 0;
BOOL clipRan = 0;
HANDLE clipHandle;
int fillPack(char* name, int Remove, void* hMod) {
    if (strlen(name) > 25) {
        printf("Name must be 25 characters max\n");
        return 1;
    }

    for (int i=0; i < 8; i++) {
        void* newAddr;
        if (Remove == 1) {
            if (strcmp(name,  ((char*)packs) + (i*40 + 4)) != 0) continue;
            memcpy(&newAddr, &((unsigned char*)packs)[i*40 + 32], sizeof(void*));
            if (!newAddr) continue;

            if (strcmp(name, "Clip") == 0) {
                if (!TerminateThread(clipHandle, 0)) {
                    printf("Error killing thread %lu\n", mygetlasterror());
                } else {
                    printf("Killed thread\n", mygetlasterror());
                }
                clipSniper = 0;
                clipRan = 0;
                ((unsigned char*)packs)[i * 40] = 0;
                return 0;
            }
        }

        if (strcmp(((char*)packs) + (i*40 + 4), name) == 0 && Remove == 0) return 2;   // Name check
        if (Remove == 1 && newAddr) {
            if (FreeLibrary((void*)newAddr)) {
                printf("Unloaded dll\n");
                // Setting flag to 0
                ((unsigned char*)packs)[i * 40] = 0;
            } else {
                printf("Cant unload dll\n");
            }
            return 4;
        }  
        
        if (((unsigned char*)packs)[i * 40] == 0) {                     // Empty entry find
            ((unsigned char*)packs)[i * 40] = 1;

            // copy hMod
            memcpy(&((unsigned char*)packs)[i*40 + 32], &hMod, sizeof(void*));

            // copy name
            for (int j=0; j < strlen(name); j++) {
                ((unsigned char*)packs)[i*40+4+j] = (unsigned char*)name[j];
            }

            return 0;
        } 
    }

    // If full return 3 8 max
    return 3;
}

typedef void (__stdcall *cmdPack)(char*, int, int);
cmdPack cmd;
void* cmdMod = NULL;
// Move

struct mystructs {
PPEB pebaddr;
PRTL_USER_PROCESS_PARAMETERS params;
BYTE BeingDebugged;
void* Base;
void* heap;
void* Entry;
}peb;

struct myparams {

WCHAR *fullPath;

}myparams;

int isAPI = 0;

typedef NTSTATUS (NTAPI* pNtTerminateProcess)(HANDLE, NTSTATUS);

typedef NTSTATUS(NTAPI* pNtQueryInformationProcess)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);

WCHAR imagePath[MAX_PATH] = {0};

typedef struct _KSYSTEM_TIME {
    ULONG LowPart;
    LONG High1Time;
    LONG High2Time;
} KSYSTEM_TIME;

typedef enum _NT_PRODUCT_TYPE {
    NtProductWinNt = 1,       // Workstation
    NtProductLanManNt,        // Server
    NtProductServer           // Domain Controller
} NT_PRODUCT_TYPE, *PNT_PRODUCT_TYPE;

typedef enum _ALTERNATIVE_ARCHITECTURE_TYPE {
    StandardDesign,
    NEC98x86,
    EndAlternatives
} ALTERNATIVE_ARCHITECTURE_TYPE;

#define PROCESSOR_FEATURE_MAX 64

typedef struct _KUSER_SHARED_DATA {
    ULONG TickCountLowDeprecated;
    ULONG TickCountMultiplier;
    KSYSTEM_TIME InterruptTime;
    KSYSTEM_TIME SystemTime;
    KSYSTEM_TIME TimeZoneBias;
    USHORT ImageNumberLow;
    USHORT ImageNumberHigh;
    WCHAR NtSystemRoot[260];
    ULONG MaxStackTraceDepth;
    ULONG CryptoExponent;
    ULONG TimeZoneId;
    ULONG LargePageMinimum;
    ULONG AitSamplingValue;
    ULONG AppCompatFlag;
    ULONGLONG RNGSeedVersion;
    ULONG GlobalValidationRunlevel;
    LONG TimeZoneBiasStamp;
    ULONG NtBuildNumber;
    NT_PRODUCT_TYPE NtProductType;
    BOOLEAN ProductTypeIsValid;
    BOOLEAN Reserved0[1];
    USHORT NativeProcessorArchitecture;
    ULONG NtMajorVersion;
    ULONG NtMinorVersion;
    BOOLEAN ProcessorFeatures[PROCESSOR_FEATURE_MAX];
    ULONG Reserved1;
    ULONG Reserved3;
    ULONG TimeSlip;
    ALTERNATIVE_ARCHITECTURE_TYPE AlternativeArchitecture;
    ULONG BootId;
    LARGE_INTEGER SystemExpirationDate;
    ULONG SuiteMask;
    BOOLEAN KdDebuggerEnabled;
    union {
        UCHAR MitigationPolicies;
        struct {
            UCHAR NXSupportPolicy : 2;
            UCHAR SEHValidationPolicy : 2;
            UCHAR CurDirDevicesSkippedForDlls : 2;
            UCHAR Reserved : 2;
        };
    };
    USHORT CyclesPerYield;
    ULONG ActiveConsoleId;
    ULONG DismountCount;
    ULONG ComPlusPackage;
    ULONG LastSystemRITEventTickCount;
    ULONG NumberOfPhysicalPages;
    BOOLEAN SafeBootMode;
    union {
        UCHAR VirtualizationFlags;
        struct {
            UCHAR ArchStartedInEl2 : 1;
            UCHAR QcSlIsSupported : 1;
        };
    };
    UCHAR Reserved12[2];
    union {
        ULONG SharedDataFlags;
        struct {
            ULONG DbgErrorPortPresent : 1;
            ULONG DbgElevationEnabled : 1;
            ULONG DbgVirtEnabled : 1;
            ULONG DbgInstallerDetectEnabled : 1;
            ULONG DbgLkgEnabled : 1;
            ULONG DbgDynProcessorEnabled : 1;
            ULONG DbgConsoleBrokerEnabled : 1;
            ULONG DbgSecureBootEnabled : 1;
            ULONG DbgMultiSessionSku : 1;
            ULONG DbgMultiUsersInSessionSku : 1;
            ULONG DbgStateSeparationEnabled : 1;
            ULONG SpareBits : 21;
        };
    };
    ULONG DataFlagsPad[1];
    ULONGLONG TestRetInstruction;
    LONGLONG QpcFrequency;
    ULONG SystemCall;
    ULONG Reserved2;
    ULONGLONG FullNumberOfPhysicalPages;
    ULONGLONG SystemCallPad[1];
    union {
        KSYSTEM_TIME TickCount;
        ULONG64 TickCountQuad;
        struct {
            ULONG ReservedTickCountOverlay[3];
            ULONG TickCountPad[1];
        };
    };
    ULONG Cookie;
    ULONG CookiePad[1];
    LONGLONG ConsoleSessionForegroundProcessId;
    ULONGLONG TimeUpdateLock;
    ULONGLONG BaselineSystemTimeQpc;
    ULONGLONG BaselineInterruptTimeQpc;
    ULONGLONG QpcSystemTimeIncrement;
    ULONGLONG QpcInterruptTimeIncrement;
    UCHAR QpcSystemTimeIncrementShift;
    UCHAR QpcInterruptTimeIncrementShift;
    USHORT UnparkedProcessorCount;
    ULONG EnclaveFeatureMask[4];
    ULONG TelemetryCoverageRound;
    USHORT UserModeGlobalLogger[16];
    ULONG ImageFileExecutionOptions;
    ULONG LangGenerationCount;
    ULONGLONG Reserved4;
    ULONGLONG InterruptTimeBias;
    ULONGLONG QpcBias;
    ULONG ActiveProcessorCount;
    UCHAR ActiveGroupCount;
    UCHAR Reserved9;
    union {
        USHORT QpcData;
        struct {
            UCHAR QpcBypassEnabled;
            UCHAR QpcReserved;
        };
    };
    LARGE_INTEGER TimeZoneBiasEffectiveStart;
    LARGE_INTEGER TimeZoneBiasEffectiveEnd;
    XSTATE_CONFIGURATION XState;
    KSYSTEM_TIME FeatureConfigurationChangeStamp;
    ULONG Spare;
    ULONG64 UserPointerAuthMask;
    XSTATE_CONFIGURATION XStateArm64;
    ULONG Reserved10[210];
} KUSER_SHARED_DATA, *PKUSER_SHARED_DATA;

typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX, *PSYSTEM_HANDLE_TABLE_ENTRY_INFO_EX;

typedef struct _SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
} SYSTEM_HANDLE_INFORMATION_EX, *PSYSTEM_HANDLE_INFORMATION_EX;

//defined my own PEB to get BITFIELD and other structures in the future
typedef struct _MYPEB {
    BYTE Reserved1[2];
    BYTE BeingDebugged;
        union {
        BYTE BitField;
        struct {
            BYTE ImageUsesLargePages : 1;
            BYTE IsProtectedProcess : 1;
            BYTE IsImageDynamicallyRelocated : 1;
            BYTE SkipPatchingUser32Forwarders : 1;
            BYTE IsPackagedProcess : 1;
            BYTE IsAppContainer : 1;
            BYTE IsProtectedProcessLight : 1;
            BYTE IsLongPathAwareProcess : 1;
        };
    };
    union {
    ULONG CrossProcessFlags;
    struct {
        ULONG ProcessInJob : 1;
        ULONG ProcessInitializing : 1;
        ULONG ProcessUsingVEH : 1;
        ULONG ProcessUsingVCH : 1;
        ULONG ProcessUsingFTH : 1;
        ULONG ReservedBits0 : 27;
    };
};
    PVOID Reserved3[2];
    PPEB_LDR_DATA Ldr;
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters;
    PVOID Reserved4[3];
    PVOID AtlThunkSListPtr;
    PVOID Reserved5;
    ULONG Reserved6;
    PVOID Reserved7;
    ULONG Reserved8;
    ULONG AtlThunkSListPtr32;
    PVOID ProcessHeap;
    PVOID Reserved9[45];
    BYTE Reserved10[96];
    PPS_POST_PROCESS_INIT_ROUTINE PostProcessInitRoutine;
    BYTE Reserved11[128];
    PVOID Reserved12[1];
    ULONG SessionId;
} MYPEB;

typedef struct _MY_PEB_LDR_DATA {
    ULONG Length;
    BOOLEAN Initialized;
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
} MY_PEB_LDR_DATA, *PMY_PEB_LDR_DATA;

typedef struct _MY_LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
    // Padding or additional fields could follow if needed
} MY_LDR_DATA_TABLE_ENTRY;

typedef NTSTATUS(NTAPI* pNtQuerySystemInformation)(
    SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);

typedef enum _MEMORY_INFORMATION_CLASS {
    MemoryBasicInformation
} MEMORY_INFORMATION_CLASS;

typedef NTSTATUS (NTAPI *pNtQueryVirtualMemory)(
    HANDLE, PVOID, MEMORY_INFORMATION_CLASS, PVOID, SIZE_T, PSIZE_T
);

typedef struct _WIN_CERTIFICATE
{
    DWORD       dwLength;
    WORD        wRevision;
    WORD        wCertificateType;   // WIN_CERT_TYPE_xxx
    BYTE        bCertificate[ANYSIZE_ARRAY];

} WIN_CERTIFICATE, *LPWIN_CERTIFICATE;

// storing all imports and its address into a struct
typedef struct {
    char name[128];
    FARPROC address;
} Imports;
__declspec(dllexport) Imports imports[5000];
size_t countImport = 0;

// using cpuid to pull CPU vendor name
int getCPUVendor() {

    // https://www.felixcloutier.com/x86/cpuid
    // 0F A2 - Returns processor identification and feature information to the EAX, EBX, ECX, and EDX registers, as determined by input entered in EAX (in some cases, ECX as well).
    
    int cpu_info[4];
    __cpuid(cpu_info, 0);

    char vendor[13]; // Always 13 bytes
    memcpy(&vendor[0], &cpu_info[1], 4); // first 4 bytes are in ebx
    memcpy(&vendor[4], &cpu_info[3], 4); // second in edx
    memcpy(&vendor[8], &cpu_info[2], 4); // third in ecx
    vendor[12] = '\0';

    printf("CPU: %s\n", vendor);

    if (mystrcmp(vendor, "AuthenticAMD") == 0) {
    int amdinfo[4];
    __cpuidex(&amdinfo, 0x80000001, 0);
    printf("Advanced Bit Manipulation: %02X\n", ((amdinfo[2] >> 5)) & 1);
    printf("Extended Processor Signature: %p\n", amdinfo[2]);

    int amd[4];
    __cpuidex(&amd, 0x80000002, 0);
    printf("%c", amd[0]);
    printf("%c", amd[0] >> 8);
    printf("%c", amd[0] >> 16);
    printf("%c", amd[0] >> 24);
    printf("%c", amd[1]);
    printf("%c", amd[1] >> 8);
    printf("%c", amd[1] >> 16);
    printf("%c", amd[1] >> 24);
    printf("%c", amd[2]);
    printf("%c", amd[2] >> 8);
    printf("%c", amd[2] >> 16);
    printf("%c\n", amd[2] >> 24);
    }

} 

// Optamized code written in my assembler
#pragma section(".jit", read, execute)
__declspec(align(16))
// assembly optamized strcmp
__declspec(allocate(".jit")) unsigned char oStrCmp[] = {0x48, 0xC7, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x48, 0x0F, 0xB6, 0x19, 0x48, 0x0F, 0xB6, 0x32, 0x48, 0x39, 0xDE, 0x0F, 0x85, 0x3C, 0x00, 0x00, 0x00, 0x48, 0x81, 0xFE, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x84, 0x27, 0x00, 0x00, 0x00, 0x48, 0x81, 0xFB, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x48, 0x81, 0xC1, 0x01, 0x00, 0x00, 0x00, 0x48, 0x81, 0xC2, 0x01, 0x00, 0x00, 0x00, 0x48, 0x81, 0xC0, 0x01, 0x00, 0x00, 0x00, 0xE9, 0xBB, 0xFF, 0xFF, 0xFF, 0x48, 0xC7, 0xC0, 0x00, 0x00, 0x00, 0x00, 0xC3, 0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, 0xC3, 0xC3 };
// SIMD 16 bit cmp
__declspec(allocate(".jit")) unsigned char strcmp16[] = {0x48, 0xC7, 0xC3, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0x6F, 0x01, 0xF3, 0x0F, 0x6F, 0x0A, 0x66, 0x0F, 0xC2, 0xC1, 0x00, 0x66, 0x0F, 0x50, 0xC0, 0x48, 0x81, 0xC1, 0x10, 0x00, 0x00, 0x00, 0x48, 0x81, 0xC2, 0x10, 0x00, 0x00, 0x00, 0x48, 0x81, 0xC3, 0x10, 0x00, 0x00, 0x00, 0x4C, 0x39, 0xC3, 0x0F, 0x85, 0xD1, 0xFF, 0xFF, 0xFF, 0xC3, 0x48, 0x89, 0xC0, 0x00 };
__declspec(allocate(".jit")) unsigned char clr[] = {0x51, 0x48, 0xC7, 0xC7, 0x08, 0x00, 0x00, 0x00, 0x48, 0xC1, 0xE7, 0x1C, 0x48, 0x81, 0xC7, 0x08, 0x00, 0x00, 0x00, 0x48, 0x89, 0xF8, 0x0F, 0xA2, 0x48, 0x89, 0xD8, 0x48, 0x81, 0xE0, 0x01, 0x00, 0x00, 0x00, 0x48, 0x81, 0xF8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x85, 0x0B, 0x00, 0x00, 0x00, 0x59, 0x48, 0x89, 0xC8, 0x0F, 0x01, 0xFC, 0xC3, 0x48, 0x89, 0xC0, 0x48, 0x89, 0xC0, 0x59, 0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00, 0xC3, 0x48, 0x89, 0xC0 };
// Helpers

int mystrlen(char* buff) {
    for (int i=0; ;i++) {
    if ((unsigned char)buff[i] == 0x00) return i;
    }
}

int cpyNum = 0;
int mystrcmp(char* one, char* two) {

    // SIMD 16 bytes
    if (mystrlen(one) % 16 == 0 && mystrlen(two) % 16 == 0 && mystrlen(one) > 16 && mystrlen(two) > 16 ) {
    unsigned long long (*st)() = strcmp16;
    int res = st(one, two, mystrlen(one));
    if (res == 3) return 0;
    return 1;
    }

    // scalar
    int (*cmp)() = oStrCmp;
    return cmp(one, two);
}

int mystrstr(char* buff, char* string, int size) {

    for (int i=0; i < 100; i++) {
        
        if ((unsigned char)buff[i] != (unsigned char)string[0]) continue;

        for (int j=0; j < size; j++) {
        
        if (j == size) return 1;

        if (string[j + 1] == 0) return 1;

        if ((unsigned char)buff[i + j] != (unsigned char)string[j]) return 0;

        }
    }
    return 0;
}

// hardware cache clear using clrzero
int clrCache(unsigned char* address, int size) {

    void* (*clrexec)() = clr;

    for (int p=0; p < size / 64; p++) {

    void* res = clrexec(address+64*p);  // clears 64 bytes using clrzero ins on AMD, fallback if cpuid bit isnt flipped
    
    if (res != 1) continue; 
    
    for (int i=0; i < size; i++) {
        address[i] = 00;
    }

    return 0;

    }

}

int myisAlpha(unsigned char byte) {
    if (byte >= 65 && byte <= 90 || byte <= 122 && byte >= 97) {
        return 1;
    }
    return 0;
}

int myisprint(unsigned char byte) {
    if (byte >= 0x20 && byte <= 0x7E) return 1;
    return 0;
}

int toUpper(unsigned char byte) {
    if (byte >= 97) {
        byte -= 32;
    } 
    return byte;
}

char* zero(char* buff, char* delimiter) {
    int size = mystrlen(buff);
    for (int i=0; i < size; i++) {
        if (buff[i] == delimiter) {
            buff[i] = '\0'; 
            return buff;
        }
    }
}

void* oldHandle = 0;
void* mystdhandleIN(int num) {
    
    void* teb = __readgsqword(0x60);
    unsigned char* param = *(unsigned long long**)((unsigned char*)teb + 0x20);
    
    if (num == 1) { // in
    return *(unsigned long long**)(param + 32);
    }

    if (num == 2) { // out
        return *(unsigned long long**)(param + 40);
    }

    if (num == 4) { // patch
        oldHandle = *(unsigned long long**)(param + 40);
        *(unsigned long long**)(param + 40) = 00000000;
        return *(unsigned long long**)(param + 40);
    }

    if (num == 5) {
        *(unsigned long long**)(param + 40) = oldHandle;
        return *(unsigned long long**)(param + 40);
    }
}

int writeCon(char* buff) {
    void* handle = mystdhandleIN(2);
    WriteFile(handle, buff, mystrlen(buff), 0, 0);
    return 0;
}

int wideLen(wchar_t* word) {
    for (int i=0; i < MAX_PATH; i++) {
        if (word[i] == 00 && word[i+1] == 00) return i+1;
    }
}
int wideToChar(wchar_t* word, char* out, int size) {

    for (int i=0; i < size; i++) {
        if (word[i] == 00 && word[i+1] == 00) {
            out[i] = 00;
            break;
        }
        if (word[i] == 00) continue;
        out[i] = word[i];
    }
    
    return 0;
}
int charToWide(char* string, wchar_t* out) {

    int outTracker = 0;
    for (int i=0; i < strlen(string) + 1; i++) {
        out[i] = string[i];
    }

    return 0;
}

int mygetlasterror() {
    return __readgsqword(0x68);
}

// got this from ntdoc https://ntdoc.m417z.com/thread_last_syscall_information
// fun fact: current threads handle is ignored in same process (Throws a 0xC0000D)
typedef struct _THREAD_LAST_SYSCALL_INFORMATION
{
    PVOID   FirstArgument;
    USHORT  SystemCallNumber;
    USHORT  Reserved;
    ULONG64 WaitTime;
} THREAD_LAST_SYSCALL_INFORMATION;

// found this flag (21) in ntddk.h and investigated further
int getLastSyscall(int threadNum) {
 
    void* thread = OpenThread(THREAD_ALL_ACCESS, 0, threadNum);

    NTSTATUS (*threadInfo)() = GetProcAddress(GetModuleHandle("ntdll.dll"), "NtQueryInformationThread");

    THREAD_LAST_SYSCALL_INFORMATION out;

    int ret = 0;
    NTSTATUS stat = threadInfo(thread, 21, &out, 24, &ret);
    if (ret == 0) return 1;

    printf("first arg:\t%p\n", out.FirstArgument);
    printf("syscall:\t%p\n", out.SystemCallNumber);
    printf("wait:\t\t%p\n", out.WaitTime);

}

int Score; // Globally Function tracking
BOOL MalCheck(char* funcName) {

if (mystrcmp(funcName, "VirtualAlloc") == 0) {
Score += 30;
}

else if (mystrcmp(funcName, "WriteProcessMemory") == 0) {
Score += 30;
}

if (mystrcmp(funcName, "VirtualAllocEx") == 0) {
Score += 30;
}

else if (mystrcmp(funcName, "CreateRemoteThread") == 0) {
Score += 50;
}

else if (mystrcmp(funcName, "CreateRemoteThreadEx") == 0) {
Score += 50;
}

else if (mystrcmp(funcName, "VirtualProtect") == 0) {
Score += 30;
}


return TRUE;
}

// checking for + and reading until and checking in between from capstone op_str
DWORD64 extract_offset_from_operand(const char* op_str) {

    const char* plus = strstr(op_str, "+");
    if (!plus) return 0;

    const char* end = strchr(plus, ']');
    if (!end) return 0;

    char temp[32] = {0};
    strncpy(temp, plus + 1, end - plus - 1);

    return strtoull(temp, NULL, 0);
    }

uintptr_t alloc(BYTE* remoteMem, int startingOffset, unsigned char* data) {


    int sizeOfData = mystrlen((char*)data);

    int i;
    for (i=0; i < sizeOfData; i++) {
        remoteMem[startingOffset + i] = data[i];
    }

    // storing offset of data
    uintptr_t offset = (uintptr_t)remoteMem[startingOffset + i];

    for (int j = 0; j < 100; j++) {
    remoteMem[startingOffset + sizeOfData + j] = 0x00;
    }

    //printf("Offset: %llx\n", startingOffset + sizeOfData);

    return offset + 100;

}

int allocStdin(BYTE* remoteMem, int startingOffset, FILE* data) {

    // Cannot overun because 100 input can never overrun the 200 safety gap
    if (startingOffset + 200 >= 0x2000) {
        printf("Buffer is getting full, free is coming soon, restart the app...\n");
        return 0;
    }

    int i = 0;
    int ch;

    while ((ch = fgetc(data)) != EOF && ch != '\n' && i < 100) {
        // Safety check
        if ((startingOffset + i) < 0x2000) {
        remoteMem[startingOffset + i] = (BYTE)ch;
        }
        i++;
    }

    int sizeOfData = i;

    // storing offset of data
    uintptr_t offset = (uintptr_t)remoteMem[startingOffset + i];

    for (int j = 0; j < 100; j++) {
    remoteMem[startingOffset + sizeOfData + j] = 0x00;
    }

    //printf("Offset: %llx\n", startingOffset + sizeOfData);

    return startingOffset + sizeOfData + 100;

}

BYTE AllocatedRegion[0x1000];
int offsetHandles; // first allocation offset
int offsetDump; // current do + 100
int offsetHardwareBreak;
BYTE* readAlloc(BYTE* remoteMem, int startingOffset) {

    BYTE* temp = AllocatedRegion + 900;

    int i;
    for (i=0; i < 100; i++) {

        if (remoteMem[startingOffset + i] == 0x00) break;

        temp[i] = remoteMem[startingOffset + i];

        //printf("%02X ", temp[i]);

    }

    temp[i] = 0x00;

    return temp;


}

int aggresive = 0;

typedef struct {
    char string[16];
    int density;
} avxKey;
static const avxKey key[] = {{"xmm", 1}, {"zmm", 1}, {"ymm", 1}};
int avxCheck(char* opstr) {
    for (int i=0; i < 3; i++) {
    if (mystrstr(opstr, key[i].string, mystrlen(key[i].string)) != 0) {
        return key[i].density;
    }
    }
    return 0;
}

int readString(uint64_t bytes, char* out) {

    if ((bytes >> 64) == 00) return 1;
    for (int i=0; i < 8; i++) {
        if (myisprint((bytes >> (i*8) & 0xFF))) {
        out[i] = (bytes >> (i*8) & 0xFF);
        } else { return 1; }
    }
    return 0;
}

typedef struct {
    uint64_t address;
    DWORD size;
    char mnum[10];
    char asm[50];
} opstr;

typedef struct {
    uint64_t begin;
    uint64_t end;
    DWORD size; 
    DWORD num;
    BYTE firstByte;
    opstr op[5];
    BYTE type;

} function;

function* functions;    // each function has its own struct and opstr embeded struct

typedef struct {
void* start;
void* end;
char name[32];
} CodeRegion;

typedef struct {
CodeRegion* codeBounds;
} Regions;

Regions* codeRegions;

int numOfFunction = 0;

// typedef struct {
//     uint64_t address;
// } Last;
// Last lastCalled[10] = {0, 0, 0, 0, 0, 0, 0, 0};

int insideJmp = 0;
csh handle; // Global capstone handle for entire process

// Capstone disasm
BOOL disasm(HANDLE hProcess, uint8_t *code, int size, uint64_t address, int funcNum, int tillRET) {
    cs_insn *insn;
    cs_insn *insn2;         // for jmp and call trace 
    size_t count;           // opstr count from capstone

    // First struct entry is the .text just like PE basically codeBounds[0].start
    //if (address < codeRegions->codeBounds->start|| address > codeRegions->codeBounds->end) return 0;

    numOfFunction = 0;

    int avxDensity = 0;
    // Disassemble
    count = cs_disasm(handle, code, size, address, 0, &insn);

    if (count > 0) {

        int numofInstructions = 0;
        for (size_t i = 0; i < count; i++) {
            int printed = 0;

            unsigned char avxBuff[5];
            avxBuff[0] = insn[i].op_str[0];
            avxBuff[1] = insn[i].op_str[1];
            avxBuff[2] = insn[i].op_str[2];
            avxBuff[3] = 00;
            avxDensity += avxCheck(avxBuff);            

            if (insn[i].bytes == 0xC3) break;
            for (int k=0; k < countImport; k++) {

                    if (mystrstr(insn[i].op_str, "[rip +", 6) != NULL) {

                    uint64_t rip = insn[i].address + insn[i].size;

                    DWORD64 offset = extract_offset_from_operand(insn[i].op_str);

                    uint64_t finalAddress = rip + offset;
                            
                    uint64_t finalComputedAddress = 0;
                    if (!ReadProcessMemory(hProcess, finalAddress, &finalComputedAddress, 8, NULL)) {
                        //printf("Error reading %lu\n", mygetlasterror());
                        return 0;
                    }
        

                    if (finalComputedAddress == (uint64_t)(uintptr_t)imports[k].address) {
                    
                        //printf("%llX - %llX\n", finalComputedAddress, imports[k].address);
                        printf("\x1b[32m%s ->\x1b[0m 0x%"PRIx64":\t%s\t%s\n", imports[k].name, (uint64_t)imports[k].address, insn[i].mnemonic, insn[i].op_str);

                        // Checking function names and giving a global Score
                        MalCheck(imports[k].name);

                        if (Score > 60) {
                            writeCon("Malicous File found!\n");
                            getchar();
                        }

                        numOfFunction++;

                } else {
                    if (printed == 0) {
                    char outString[16];
                    // printing rip resolved addr + either string or bytes
                    if (readString(finalComputedAddress, &outString) == 0) {
                    outString[8] = '\0';
                    printf("0x%"PRIx64":\t%s\t%s -> 0x%p -> %s\n", insn[i].address, insn[i].mnemonic, insn[i].op_str, finalAddress, outString);
                    } else {
                    printf("0x%"PRIx64":\t%s\t%s -> 0x%p -> ", insn[i].address, insn[i].mnemonic, insn[i].op_str, finalAddress);
                    if (((finalComputedAddress >> 5*8) & 0xFF) != 0x7F) {
                    for (int p=0; p < 8; p++) {
                        printf("%02X ", (finalComputedAddress >> p*8) & 0xFF);
                    }
                    printf("\n");
                    } else {
                        printf("0x%p\n", finalComputedAddress);
                    }

                    unsigned char pe4d = finalComputedAddress >> 64;
                    unsigned char pe5a = finalComputedAddress >> 72;
                    if (pe4d == 0x4D && pe5a == 0x5A) {
                    printf("[!] Loading of a Dll found\n");
                    writeCon("Would you like to walk it?\n");
                    char buff[16];
                    fgets(buff, sizeof(buff), stdin);
                    buff[strcspn(buff, "\n")] = '\0';

                    if (mystrcmp(buff, "no") != 0) {
                    checkRemoteDLL(hProcess, finalAddress, 100);
                    if (getRemoteImports(hProcess, 0, 0, finalAddress) == 3) {
                        printf("Found Malware!\n");
                    }
                    getchar();
                    }

                    }


                    }
                    printed = 1;
                    }
                }

                continue;

            }

            if (strncmp(insn[i].op_str, "0x", 2) == 0) {

                DWORD64 final = strtoull(insn[i].op_str, NULL, 0);

                //printf("Final: %llX - %llX\n", final, (uint64_t)imports[k].address);

                if (final == (uint64_t)(uintptr_t)imports[k].address) {
                    writeCon("Import Found\n");
                    printf("\x1b[32m%s ->\x1b[0m 0x%"PRIx64":\t%s\t%s\n", imports[k].name, (uint64_t)imports[k].address, insn[i].mnemonic, insn[i].op_str);
                    continue;
                }

            }
            }

            printf("0x%"PRIx64":\t%s\t%s\n", insn[i].address, insn[i].mnemonic, insn[i].op_str, insn[i].bytes);

            // GUI TRACKER //
            if (isAPI == 1) {
            for (int p=0; p < insn[i].size; i++) {
                unsigned char bytes[128];
                snprintf(&bytes, 128, "0x%"PRIx64":\t%s\t%s\r\n", insn[i].address, insn[i].mnemonic, insn[i].op_str);   
                sendOutputToGui(bytes);                        
            }  
            }
            //

            if (i < 5) {   // 80 is max opstr size for saving, I dont want 500mb files lol this keeps it around 30 - 100 mb
            functions[funcNum].op[i].size = mystrlen(insn[i].op_str);
            strcpy(functions[funcNum].op[i].asm, insn[i].op_str);
            strcpy(functions[funcNum].op[i].mnum, insn[i].mnemonic);
            functions[funcNum].op[i].address = insn[i].address;
            }

            if (mystrcmp(insn[i].mnemonic, "ret") == 0 && tillRET == 1) {
                cs_free(insn, count);
                return 0;
            }
            
            // Call and jmp trace
            if (mystrcmp(insn[i].mnemonic, "call") == 0 && insn[i].op_str[0] == '0' && insn[i].op_str[1] == 'x' || mystrcmp(insn[i].mnemonic, "jmp") == 0 && insn[i].op_str[0] == '0' && insn[i].op_str[1] == 'x') {

                unsigned char bytes[100];
                ULONGLONG target = 0;
                if (sscanf(insn[i].op_str, "%llx", &target) != 1 || target == 0) {
                return FALSE;
                }

                if (insn[i].mnemonic[0] == 'j') {
                writeCon("\n+++++++JMP-TRACE+++++++++\n");
                } else {
                writeCon("\n+++++++CALL-TRACE+++++++++\n");
                }

                // 999 to catch ret or even jmp
                unsigned char rawCall[999];
                if (!ReadProcessMemory(hProcess, (void*)target, &rawCall, sizeof(rawCall), NULL)) {
                    printf("Error reading memory %lu - %p\n", mygetlasterror(), bytes);
                    continue;
                }

                int newCount = cs_disasm(handle, rawCall, sizeof(rawCall), target, 0, &insn2);

                if (newCount > 0) {
                    for (int j=0; j < newCount; j++) {
                    if (insn[i].mnemonic[0] == 'j') {
                    printf("\x1b[95m");
                    printf(" JMP: 0x%"PRIx64":\t%s\t%s\n", insn2[j].address, insn2[j].mnemonic, insn2[j].op_str, insn2[j].bytes);
                    //disasm(hProcess, rawCall, 100, insn2[j].address, 0, 1);
                    // insideJmp ^= 1;
                    // if (insideJmp == 1) {
                    // disasm(hProcess, rawCall, 999, insn2[j].address, 0, 1);
                    // return 0;
                    // }
                    } else {
                    printf("\x1b[92m");
                    printf(" CALL: 0x%"PRIx64":\t%s\t%s\n", insn2[j].address, insn2[j].mnemonic, insn2[j].op_str, insn2[j].bytes);
                    }
                    printf("\x1b[0m");                  
                    if (mystrcmp(insn2[j].mnemonic, "ret") == 0 || mystrcmp(insn2[j].mnemonic, "jmp") == 0) break;
                    }
                }

                cs_free(insn2, newCount);
                // for (int p=0; p < 10; p++) {
                //     if (lastCalled[p].address == 0) {
                //         lastCalled[p].address = target;
                //         if (p == 10) {
                //             for (int j=0; j < 10; j++) {
                //                 lastCalled[j].address = 0;
                //             }
                //         }
                //     }
                // } 
                //disasm(hProcess, rawCall, 999, target, 0, 1);
                printf("EOC=====================================\n");
            }

            if (numofInstructions > 500) {
                writeCon("Large Dump Press Enter to Continue...\n");
                numofInstructions = 0;
                getchar();
            }
            numofInstructions++;
        }

    } else {
        writeCon("Failed to disassemble\n");
        cs_free(insn, count);
        return 0;
    }

    if (aggresive == 1) {
        writeCon("\n[!]Results:\n");
        printf("AVX:");
        for (int p=0; p < 32; p++) {
            if (p <= avxDensity) {
                printf("[+]");
            } else {
                printf("[ ]");
            }
        }

        printf("\n");
        
    } 
    cs_free(insn, count);
    return 0;
}

// Kuser
BOOL getSystemInfo() {
    KUSER_SHARED_DATA* sharedData = (KUSER_SHARED_DATA*)(0x7FFE0000);
    KSYSTEM_TIME systemTime = sharedData->SystemTime;
   
    printf("TickCountLowDeprecated: %lu\n", sharedData->TickCountLowDeprecated);
    printf("TickCountMultiplier: %lu\n", sharedData->TickCountMultiplier);
    printf("SystemTime.LowPart: %lu\n", sharedData->SystemTime.LowPart);
    printf("NtSystemRoot: %ws\n", sharedData->NtSystemRoot);
    printf("NtBuildNumber: %lu\n", sharedData->NtBuildNumber);
    printf("NtProductType: %d\n", sharedData->NtProductType);
    printf("ProductTypeIsValid: %d\n", sharedData->ProductTypeIsValid);
    printf("NtMajorVersion: %lu\n", sharedData->NtMajorVersion);
    printf("NtMinorVersion: %lu\n", sharedData->NtMinorVersion);
    printf("SuiteMask: %lu\n", sharedData->SuiteMask);
    printf("KdDebuggerEnabled: %d\n", sharedData->KdDebuggerEnabled);
    printf("ActiveConsoleId: %lu\n", sharedData->ActiveConsoleId);
    printf("SafeBootMode: %d\n", sharedData->SafeBootMode);
    printf("ConsoleSessionForegroundProcessId: %lld\n", sharedData->ConsoleSessionForegroundProcessId);
    printf("QpcFrequency: %lld\n", sharedData->QpcFrequency);
    printf("SystemCall: %lu\n", sharedData->SystemCall);
    printf("Cookie: %lu\n", sharedData->Cookie);
    printf("TimeUpdateLock: %llu\n", sharedData->TimeUpdateLock);
    printf("QpcBias: %llu\n", sharedData->QpcBias);
    printf("ActiveProcessorCount: %lu\n", sharedData->ActiveProcessorCount);
    printf("UserPointerAuthMask: %llu\n", sharedData->UserPointerAuthMask);
    printf("Boot ID: %lu\n", sharedData->BootId);

    return 0;
}

//Helper to get VA
BYTE* VAFromRVA(DWORD rva, PIMAGE_NT_HEADERS nt, BYTE* base) {
    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++, section++) {
        DWORD sectionVA = section->VirtualAddress;
        DWORD sectionSize = section->Misc.VirtualSize;
        if (rva >= sectionVA && rva < (sectionVA + sectionSize)) {
            return base + section->PointerToRawData + (rva - sectionVA);
        }
    }
    return NULL;
}

void addImport(char* funcName, FARPROC addr) {
    if (countImport >= 4999) return 1;   // probably never will max out
    strncpy(imports[countImport].name, funcName, sizeof(imports[countImport].name) - 1);
    imports[countImport].address = addr;
    countImport++;
    return 0;
}

int currentDllExportDump = 0;
typedef struct {
    char name[100];
    void* address;
    int timesCalled;
} exports;

typedef struct {
    wchar_t modName[MAX_PATH];
    FARPROC modAddress;
    exports* export;
    unsigned long exportCount;
} Dlls;

__declspec(dllexport) Dlls modules[300];
size_t countModules = 0;

// Listing all running proc
BOOL listModules() {
    for (int i=0; i < countModules; i++) {

        if (i == 0) {
            wprintf(L"\x1b[92m[+]\x1b[0m Base Address: %s\n", modules[i].modName);
        } else {
            wprintf(L"\x1b[92m[+]\x1b[0m Module %lu: %s\n", i, modules[i].modName);
            printf("\x1b[92m[+]\x1b[0m Address: 0x%llX\n", modules[i].modAddress);
        }

        if (i == countModules) {
            writeCon("[END]\n");
        }

        printf("+++++++++++++++++++++++++++++++++\n");

    }
    return TRUE;
}

HASHMAP* map;

// struct for storing hooked functions 
typedef struct {
    char name[150];
    void* address;
} HookedFunctions;

__declspec(dllexport) HookedFunctions hooked[100];
int counthooked = 0;   // Global

int breakpointSet = 0; // Global
// Reading Imported Apis
int getRemoteImports(HANDLE hProcess, char* breakFunction, BOOL entry, void* remoteDLL) {

BYTE* baseAddress;
if (remoteDLL) {
baseAddress = remoteDLL;
} else {
baseAddress = peb.Base;
}

if (peb.Base == 0) return 1;

//reading dos header
IMAGE_DOS_HEADER dh;

if (!ReadProcessMemory(hProcess, baseAddress, &dh, sizeof(IMAGE_DOS_HEADER), NULL)) {
    printf("error reading memory of process ID\n");
   return 1;
}

//checks for a valid PE file
if (dh.e_magic != IMAGE_DOS_SIGNATURE) {
    printf("error 3 %lu\n", mygetlasterror());
    return 1;
}

//getting nt headers
#ifdef _WIN64
IMAGE_NT_HEADERS64 nt;
#else
IMAGE_NT_HEADERS32 nt;
#endif

if (!ReadProcessMemory(hProcess, (BYTE*)baseAddress + dh.e_lfanew, &nt, sizeof(IMAGE_NT_HEADERS), NULL)) {
    printf("error reading NT headers from remote process\n");
    return 1;
}

//optional headers
IMAGE_OPTIONAL_HEADER oh;
if (!ReadProcessMemory(hProcess, (BYTE*)baseAddress + dh.e_lfanew + offsetof(IMAGE_NT_HEADERS, OptionalHeader), &oh, sizeof(IMAGE_OPTIONAL_HEADER), NULL)) {
    printf("Error reading Optional Header\n");
    return 1;
}

uintptr_t entryPoint = (uintptr_t)baseAddress + oh.AddressOfEntryPoint;
peb.Entry = entryPoint;


//some dlls like ntdll dont have imports
if (oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress == 0) {
    printf("Does not have any imports.\n");
    return 3;
} 


// This pain in the ass loop
// I had to do this to loop through properly
BYTE* importDescAddr = (BYTE*)baseAddress + oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;

while (importDescAddr != 0) {

// reading (BYTE*)baseAddress + oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress from remote process
IMAGE_IMPORT_DESCRIPTOR id;
if (!ReadProcessMemory(hProcess, importDescAddr, &id, sizeof(IMAGE_IMPORT_DESCRIPTOR), NULL)) {
    printf("error reading the import descriptor\n");
    return 1;
}

//Check
if (id.Name == 0) break;

// Getting import name from id using id.Name
char* importName[256];
if (!ReadProcessMemory(hProcess, (BYTE*)baseAddress + id.Name, importName, sizeof(importName), NULL)) return 1;

// if (breakpointSet == 0) {
// printf("%s\n", (char*)importName);
// }

// use these for looping
uintptr_t origThunkAddr = (uintptr_t)baseAddress + id.OriginalFirstThunk;
uintptr_t thunkAddr     = (uintptr_t)baseAddress + id.FirstThunk;

//////////////////////////////////////////
// these are only for the first read
IMAGE_THUNK_DATA origThunk = {0};
IMAGE_THUNK_DATA thunkData = {0};

if (!ReadProcessMemory(hProcess, (LPVOID)((BYTE*)origThunkAddr), &origThunk, sizeof(IMAGE_THUNK_DATA), NULL)) {
    printf("error %lu\n", mygetlasterror());
    return 1;
}

if (!ReadProcessMemory(hProcess, (LPVOID)((BYTE*)thunkAddr), &thunkData, sizeof(IMAGE_THUNK_DATA), NULL)) {
    printf("error 2 %lu\n", mygetlasterror());
    return 1;
}
///////////////////////////////////////////
int i = 0;
while (TRUE) {

        // read orig and thunk addr in the loop again to stop infinite loop
        if (!ReadProcessMemory(hProcess, (LPCVOID)origThunkAddr, &origThunk, sizeof(origThunk), NULL) || !ReadProcessMemory(hProcess, (LPCVOID)thunkAddr, &thunkData, sizeof(thunkData), NULL)) {
            printf("error reading thunk\n");
            return 0;
            }

        if (origThunk.u1.AddressOfData == 0) break;

        IMAGE_IMPORT_BY_NAME importByName;

        ReadProcessMemory(hProcess, (LPCVOID)((BYTE*)baseAddress + origThunk.u1.AddressOfData), &importByName, sizeof(IMAGE_IMPORT_BY_NAME), NULL);

        if (importByName.Name != NULL) {
        FARPROC funcAddr = (FARPROC)thunkData.u1.Function;
        

        // read into larger buffer
        BYTE importBuffer[256] = {0};  // Enough to hold most function names
        ReadProcessMemory(hProcess, (LPCVOID)((BYTE*)baseAddress + origThunk.u1.AddressOfData), &importBuffer, sizeof(importBuffer), NULL);
        

        PIMAGE_IMPORT_BY_NAME importByName = (PIMAGE_IMPORT_BY_NAME)importBuffer;

        if (remoteDLL)  {
        if (i == 50) {
            writeCon("Long list Press Enter...");
            getchar();
        }
        if (i == 0) {
        printf("Import Name: %s\n", importName);
        printf("\x1B[32m<%lu>\x1B[0m + %s 0x%p\n", i, importByName->Name, funcAddr);
        } else {
        printf("<%lu> + %s 0x%p\n", i, importByName->Name, funcAddr);
        }
        writeCon("+++++++++++++++++++++++++++++++++++++\n");
        }

        if (remoteDLL == 0) {

        // Made this tighter
        addImport(importByName->Name, funcAddr);
        
        BYTE hookedBytes[5];
        ReadProcessMemory(hProcess, funcAddr, &hookedBytes, sizeof(hookedBytes), NULL);

        if (hookedBytes[0] == 0xE9) {

            strcpy(hooked[counthooked].name, imports[i].name);

            hooked[counthooked].name[sizeof(hooked[counthooked].name) - 1] = '\0';

            hooked[counthooked].address = imports[i].address;

            if (counthooked <= 99) {
            counthooked++;
            }

        }

        }

        BYTE patch[10];
        memset(patch, 0xC3, sizeof(patch));

        if (breakFunction != NULL && mystrcmp(importByName->Name, breakFunction) == 0) {
            
            typedef void* (__stdcall *pNtSuspendProcess)(void* hProc);
            typedef void* (__stdcall *pNtResumeProcess)(void* hProc);
            pNtSuspendProcess suspend = (pNtSuspendProcess)GetProcAddress(GetModuleHandle("ntdll.dll"), "NtSuspendProcess");
            pNtResumeProcess resume = (pNtSuspendProcess)GetProcAddress(GetModuleHandle("ntdll.dll"), "NtResumeProcess");
            if (!suspend || !resume) return 0;

            suspend(hProcess);
            if (!WriteProcessMemory(hProcess, funcAddr, &patch, sizeof(patch), NULL)) {
                printf("error\n");
                resume(hProcess);
                return 0;
            } else {
                printf("\n++++++++++++++++\033[31mBreakPoints\033[0m++++++++++++++++\n");

                printf("\033[31mWrote a breakpoint at 0x%llX on function [%s]\033[0m\n", funcAddr, importByName->Name);
                resume(hProcess);
                return 0;
            }

        }

        }
        
        origThunkAddr += sizeof(IMAGE_THUNK_DATA);
        thunkAddr     += sizeof(IMAGE_THUNK_DATA);
        i++;
        }
    
// if (breakpointSet == 0) {
// printf("+++++++++++++++++++++++++++++++++++++++++++\n");
// }

// Move forward 1 ID just like my ID++
importDescAddr += sizeof(IMAGE_IMPORT_DESCRIPTOR);
}

map = malloc(sizeof(HASHMAP));  // hashmap
for (int i=0; i < 10; i++) {
    map->entry[i].currentEntry = 0;
    for (int p=0; p < 100; p++) {
    map->entry[i].entry[p].address = 00000000;
    map->entry[i].entry[p].offset = 00;
    }
}

for (int i=0; i < countImport; i++) {
    insert(map, imports[i].name, 0, imports[i].address);
}

return 0;
}

PVOID ntdllBase;
DWORD exportcount;
void* getRemoteExports(HANDLE hProcess, void* baseAddress, char* name, int startUp) {

IMAGE_DOS_HEADER dh;
if (!ReadProcessMemory(hProcess, baseAddress, &dh, sizeof(IMAGE_DOS_HEADER), NULL)) {
    printf("error reading memory of process ID\n");
    return 1;
}

if (dh.e_magic != IMAGE_DOS_SIGNATURE) return 1;

IMAGE_NT_HEADERS64 nt;
if (!ReadProcessMemory(hProcess, (BYTE*)baseAddress + dh.e_lfanew, &nt, sizeof(IMAGE_NT_HEADERS), NULL)) return 1;

IMAGE_OPTIONAL_HEADER oh;
if (!ReadProcessMemory(hProcess, (BYTE*)baseAddress + dh.e_lfanew + offsetof(IMAGE_NT_HEADERS, OptionalHeader), &oh, sizeof(IMAGE_OPTIONAL_HEADER), NULL)) return 1;

BYTE* importDescAddr = (BYTE*)baseAddress + oh.DataDirectory[0].VirtualAddress;

IMAGE_EXPORT_DIRECTORY id;
if (!ReadProcessMemory(hProcess, importDescAddr, &id, sizeof(IMAGE_EXPORT_DIRECTORY), NULL)) return 1;

//printf("Walking %p...\n", (BYTE*)baseAddress + id.Name);

exportcount = id.NumberOfNames;

if (exportcount == 0) {
    //printf("No exports but ENTRY is 0x%p\n", (void*)((BYTE*)baseAddress + oh.AddressOfEntryPoint));
    return 0;
}

DWORD* addressOfNames = (DWORD*)((BYTE*)baseAddress + id.AddressOfNames);
DWORD* AddressOfFunctions = (DWORD*)((BYTE*)baseAddress + id.AddressOfFunctions);
WORD* ordinaladdr = (WORD*)((BYTE*)baseAddress + id.AddressOfNameOrdinals);

if (startUp == 1) {
modules[countModules].export = malloc(exportcount * sizeof(exports));
modules[countModules].exportCount = exportcount;
}

for (int i=0; i < exportcount; i++) {

    DWORD nameRVA;
    if (!ReadProcessMemory(hProcess, &addressOfNames[i], &nameRVA, sizeof(DWORD), NULL)) {
    printf("error: %lu", mygetlasterror());
    break;
    }

    WORD currentOrdinal;
    if (!ReadProcessMemory(hProcess, &ordinaladdr[i], &currentOrdinal, sizeof(WORD), NULL)) {
    puts("ordinal error\n");
    break;
    }

    DWORD rva;
    if (!ReadProcessMemory(hProcess, &AddressOfFunctions[currentOrdinal], &rva, sizeof(DWORD), NULL)) {
        break;
    }
    
    char nameBuff[100];
    ReadProcessMemory(hProcess, (BYTE*)baseAddress + nameRVA, &nameBuff, sizeof(nameBuff), NULL);

    if (startUp == 1) {
    strcpy(modules[countModules].export[i].name, nameBuff); // Storing into a struct
    modules[countModules].export[i].address = (BYTE*)baseAddress + rva;
    continue;   // Stop here on startup
    }

    if (mystrcmp(name, "") == 0 || !name) {
        printf("%s - 0x%p\n", nameBuff, (BYTE*)baseAddress + rva);
        continue;
    }

    if (mystrcmp(name, nameBuff) == 0) {
        printf("%s - %p\n", nameBuff, (BYTE*)baseAddress + rva);
        if (baseAddress == ntdllBase) {
        unsigned char syscall[20];
        DWORD returned = 0;
        if (!ReadProcessMemory(hProcess, (void*)((BYTE*)baseAddress + rva), syscall, 20, &returned)) {
            printf("Failed to read: Size read <%lu>\n", returned);
            return 0;
        }
        
        writeCon("Stub: ");
        for (int i=0; i < 20; i++) {
        printf("%02X ", syscall[i]);
        }
        printf("\nsyscall: %02X\n", syscall[4]);
        
        } else {
            unsigned char outBytes[4096];
            ReadProcessMemory(hProcess, (void*)((BYTE*)baseAddress + rva), outBytes, 4096, NULL);
            for (int i=0; i < 4096; i++) {
                printf("%02X ", outBytes[i]);  
                if (outBytes[i] == 0xC3) break;
                if (i == sizeof(outBytes)) break;
                if ((i+1) % 16 == 0) printf("\n");
            }
            printf("\n");
        }

        return (void*)((BYTE*)baseAddress + rva);
    }

}

return 0;
}

//gets mbi info which is useful for checking protections on a mem region
//also, I built this for me to test regions while building this debugger
DWORD getMBI(HANDLE hProcess, LPVOID addr, int show) {
        
MEMORY_BASIC_INFORMATION mbi;
DWORD oldProtect;
    
MEMORY_INFORMATION_CLASS infoClass = MemoryBasicInformation;

pNtQueryVirtualMemory NtQueryVirtualMemory = (pNtQueryVirtualMemory)GetProcAddress(GetModuleHandle("ntdll.dll"), "NtQueryVirtualMemory");
    
NTSTATUS status = NtQueryVirtualMemory(hProcess, addr, infoClass, &mbi, sizeof(MEMORY_BASIC_INFORMATION), NULL);

if (show != 0) {
printf("\x1b[92m[+]\x1b[0m Base address: 0x%p\n", mbi.BaseAddress);
printf("\x1b[92m[+]\x1b[0m Protections: %lu\n", mbi.Protect);
printf("\x1b[92m[+]\x1b[0m State: %lu\n", mbi.State);
printf("\x1b[92m[+]\x1b[0m Partition ID: %lu\n", mbi.PartitionId);
printf("\x1b[92m[+]\x1b[0m Type: %lu\n", mbi.Type);
printf("\x1b[92m[+]\x1b[0m Protect alloc: %lu\n", mbi.AllocationProtect);
}
return mbi.Protect;

}

// List syscalls
int listSyscalls(HANDLE hProcess, void* base) {

    for (int p=0; ;p++) {
    unsigned char tmpBase[4096];
    if (!ReadProcessMemory(hProcess, (unsigned char*)base + p*4096, &tmpBase, sizeof(tmpBase), NULL)) {
        printf("Error reading 0x%p\n", tmpBase);
    }

    int q=0;    // iteration count
    for (int i=0; i < sizeof(tmpBase);i++) {

       // printf("%02X ", tmpBase[i]);
        if (tmpBase[i] == 0x0F && tmpBase[i + 1] == 0x05 && tmpBase[i + 2] == 0xC3) {
            printf("syscall stub found\n");
            int num = i - 18;
            int end = 0;
            for (int j=0; j < 21; j++) {
                
                printf("%02X ", tmpBase[num + j]);

                // E8 is the final syscall
                if (tmpBase[num+j] == 0xB8 && tmpBase[num+j+1] == 0xE8 && tmpBase[num+j+2] == 0x01) {
                    end = 1;
                }

            }

            //printf("\n<%lu>\n", q);

            if (end == 1) {
                printf("END\n");
                return 1;
            }

            q++;
            printf("\n++++++++++++++++++++++++\n");
        } 

    }
}
}

// function for general mem walking stop
int endWalk() {
    char question[8];
    writeCon("Enter to continue, q to quit\n");
    fgets(question, sizeof(question), stdin);
    zero(question, '\n');
    if (question[0] == 'q') return 1;
    return 0;
}

// find dlls backup
int findMZ(HANDLE hProcess) {

    DWORD num = 0;
    int founddll = 0;

    unsigned char* base = 0x00007FF800000000;

    while (base < 0x7FFFFFFFFFFF) {
        
    num = getMBI(hProcess, base, 0);

    if (num == 1) {
        base += 0x1000;
        continue;  
    }

    unsigned char MZ[10];
    if (!ReadProcessMemory(hProcess, base, &MZ, sizeof(MZ), NULL)) {
        base += 0x1000;
        continue;
    }

    if (MZ[0] == 'M' && MZ[1] == 'Z') {
        founddll++;
        printf("MZ found at 0x%p\n", base);
        getRemoteExports(hProcess, base, "", 0);
        if (founddll == countModules - 1) return 0;
        if (endWalk() == 1) return 0;
        
    }

    base += 0x1000;
}
}

// Finding .text section backup
int findRX(HANDLE hProcess, unsigned char* base) {

    DWORD num = 0;
    __try {
        num = getMBI(hProcess, base, 0);
    } __except(1) {
        printf("Done at %p\n", base);
        return 0;
    }

    if (num == 1) {
        printf("No access at %p\n", base);
        return 0;
    } else if (num == 64) {
        printf("Done RWX found\n");
    } else if (num == 32) {
        printf(".text at %p\n", base);

        int foundNum = 0;
        for (int i=0; ; i++) {
        unsigned char firstBytes[0x1000];
        if (!ReadProcessMemory(hProcess, base, &firstBytes, sizeof(firstBytes), NULL)) {
            return 0;
        }

        int j;
        int found = 0;
        for (j=0; j < 0x1000; j++) {
            if (firstBytes[j] != 0xC3) continue; 
            if (firstBytes[j+1] != 0xCC) continue;
            printf("%02X\n", firstBytes[j]);
            printf("ret found at %p\n", base + j);
            printf("Function Size: %lu\n", j);
            readRawAddr(hProcess, base + j, j, 0, 0);

            if (endWalk() == 1) return 0;

            base = base + j + 2;
            found = 1;
            foundNum++;
            getchar();
            break;
            }

        if (found == 0) {
            base += 0x1000;
        }
    } 
    printf("%lu\n", foundNum);
    return 0;    
}


    base += 0x1000;
    findRX(hProcess, base);
}

int BreakPoint(void* hProcess, void* address) {
    DWORD old = 0;
    int (*pVirtualProtectEx)() = GetProcAddress(GetModuleHandle("KERNELBASE.dll"), "VirtualProtect");
    if (!VirtualProtectEx(hProcess, address, 16, PAGE_EXECUTE_READWRITE | PAGE_GUARD, &old)) {
        printf("Failed to change protections %lu\n", mygetlasterror());
        return 0;
    }
    printf("Breakpoint set at %p\n", address);
    return 1;
}

int count = 0;
int walkHeap(void* hProcess, void* heapAddr) {
    for (int i=0; ; i++) {
    unsigned char buffer[0x1000];
    if (!ReadProcessMemory(hProcess, heapAddr, &buffer, sizeof(buffer), 0)) return 1;

    for (int i=0; i < 256; i++) {
        printf("%02X ", buffer[i]);
    }
    printf("Num %lu\n", count);
    count++;
    printf("\n");
    heapAddr = (unsigned char*)heapAddr + 0x1000;

    int res = getMBI(hProcess, heapAddr, 1);
    printf("res: %lu\n", res);
    if (res != 4) return 0;
    }

    return 0;
}

int dumpPointersRaw(unsigned char* bytes, int size) {
    
    for (int i=0; i < size; i+=8) {
        unsigned long long pointer = *((unsigned long long**)(bytes + i));
        if ((pointer >> 40 == 0x7F && ((pointer >> 36) & 0xF) == 0x0F) || ((pointer >> 56 == 0xFF))) { 

            char regionName[32];
            int found = 0;
            for (int p=0; p < 10; p++) {
                if (pointer <= codeRegions->codeBounds[p].end && pointer >= codeRegions->codeBounds[p].start) {
                    strcpy(regionName, codeRegions->codeBounds[p].name);
                    found = 1;
                }
            }

            for (int p=0; p < countModules; p++) {
                if (pointer == modules[p].modAddress) {
                    printf("[+] %S\n", modules[p].modName);
                    break;
                }
            }

        if (found == 1) {
        printf("Pointer found: 0x%p RVA: [%p]\t Section: %s\n", *((unsigned long long**)(bytes + i)), i, regionName);
        } else {
        printf("Pointer found: 0x%p RVA: [%p]\n", *((unsigned long long**)(bytes + i)), i);
        }

        }
    }
    return 0;
}

// Reading Raw address and parsing the data
BOOL readRawAddr(HANDLE hProcess, LPVOID base, SIZE_T bytesToRead, int funcNum, DWORD id) {

    if (bytesToRead > 0x1000) return 0;
    
    BYTE buff[0x1000];

    DWORD memoryInfo = getMBI(hProcess, base, 0);
    if (memoryInfo == 1) {
        printf("[!]Cannot read PAGE_NOACCESS\n");
        return 2;
    }


    DWORD bytesRead = 0;

    if (id != 0) {
        writeCon("Dumping using the kernel...\n");
        unsigned char kernOut[0x1000];
        if (kernelRead(id, base, &kernOut, sizeof(kernOut)) == 1) {
            return 1;
        }

        __movsb(buff, kernOut, bytesToRead);


    } else {
    // Read memory
    if (ReadProcessMemory(hProcess, base, &buff, bytesToRead, &bytesRead)) {
        printf("\x1b[92m[!]\x1b[0m Read Memory - Base: %p\n", base);
    } else {
        printf("\x1b[92m[!]\x1b[0m Read partial memory - Region base: %p\n", base);
    }
    }
    
    // Print 100 raw memory bytes
    printf("\x1b[92m[+]\x1b[0m Chars:\n");
    for (SIZE_T i = 0; i < bytesToRead; i++) {
        if (myisprint(buff[i])) {  // Very useful to print only valid chars
        printf("%c ", buff[i]);;
    }
    }
    printf("\n");

    printf("\x1b[92m[+]\x1b[0m Raw: \n");
    for (SIZE_T i = 0; i < bytesToRead; i++) {
    printf("%02X ", buff[i]);   
    if ((i +1) % 12 == 0) printf("\n");     
    }
    
    printf("\n");

    //Entropy Check
    typedef BOOL (WINAPI* pCheckEntropy)(char* buff, size_t size);
    HANDLE hEdll = LoadLibrary("entropyCheck.dll");
    if (hEdll) {
    fillPack("EntropyCheck", 0, hEdll);
    pCheckEntropy CE = (pCheckEntropy)GetProcAddress(hEdll, "CheckEntropy");
    if (!CE) return 1;
    writeCon("\nEntropy Checker Extention:\n-------------------------------\n");
    CE(buff, bytesRead);
    }
    
    if (memoryInfo == 32) {
    printf("\n\x1b[92m[+]\x1b[0m Memory Protections: [RX]\n");
    } else if (memoryInfo == 64) {
    printf("\n\x1b[92m[+]\x1b[0m Memory Protections: \x1b[92m[RWX]\x1b[0m\n");
    } else if (memoryInfo == 4) {
    printf("\n\x1b[92m[+]\x1b[0m Memory Protections: [RW]\n");
    } else if (memoryInfo == 8) {
    printf("\n\x1b[92m[+]\x1b[0m Memory Protections: [PAGE_WRITECOPY]\n");
    } else if (memoryInfo == 2) {
    printf("\n\x1b[92m[+]\x1b[0m Memory Protections: [PAGE_READONLY]\n");
    } else if (memoryInfo == 16) {
    printf("\n\x1b[92m[+]\x1b[0m Memory Protections: [PAGE_EXECUTE]\n");
    } else if (memoryInfo == 128) {
    printf("\n\x1b[92m[+]\x1b[0m Memory Protections: [PAGE_EXECUTE_WRITECOPY]\n");
    }

    for (int i=0; i < 10; i++) {
        if (codeRegions->codeBounds[i].start == 0) break;
        if (base <= codeRegions->codeBounds[i].end && base >= codeRegions->codeBounds[i].start) {
            printf("\n\x1b[92m[+]\x1b[0m Section: [%s]\n", codeRegions->codeBounds[i].name);
            // Dont disasm if .data
            if (mystrcmp(codeRegions->codeBounds[i].name, ".data") == 0 && aggresive == 0) {
                return 1;
            }
            break;
        }
    }

    if (aggresive == 1) {
        printf("\n------\x1b[92m[+]Pointers:\x1b[0m------\n");
        dumpPointersRaw(buff, bytesToRead);
    }

    // capstone
    writeCon("\n------\x1b[92m[+]Dissassembly:\x1b[0m------\n");

    // read till ret
    if (bytesToRead == 999) {
        disasm(hProcess, buff, bytesToRead, base, funcNum, 1);
        return TRUE;
    }

    disasm(hProcess, buff, bytesToRead, base, funcNum, 0);
    return TRUE;
}

DWORD funcCount = 0;   // Global
// Listing function boundaries
int getExceptionDir(HANDLE hProcess, int doDisasm) {
    
BYTE* baseAddress = peb.Base;

if (peb.Base == 0) return 1;

//reading dos header
IMAGE_DOS_HEADER dh;

if (!ReadProcessMemory(hProcess, baseAddress, &dh, sizeof(IMAGE_DOS_HEADER), NULL)) {
    printf("error reading memory of process ID\n");
   return 1;
}

//checks for a valid PE file
if (dh.e_magic != IMAGE_DOS_SIGNATURE) return 1;

//getting nt headers
IMAGE_NT_HEADERS64 nt;
if (!ReadProcessMemory(hProcess, (BYTE*)baseAddress + dh.e_lfanew, &nt, sizeof(IMAGE_NT_HEADERS), NULL)) {
    printf("error reading NT headers from remote process\n");
    return 1;
}

//optional headers
IMAGE_OPTIONAL_HEADER oh;
if (!ReadProcessMemory(hProcess, (BYTE*)baseAddress + dh.e_lfanew + offsetof(IMAGE_NT_HEADERS, OptionalHeader), &oh, sizeof(IMAGE_OPTIONAL_HEADER), NULL)) {
    printf("Error reading Optional Header\n");
    return 1;
}

DWORD rva = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
DWORD size = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;

_IMAGE_RUNTIME_FUNCTION_ENTRY* entries = malloc(size);
ReadProcessMemory(hProcess, baseAddress + rva, entries, size, NULL);

// Fill struct
funcCount = size / sizeof(_IMAGE_RUNTIME_FUNCTION_ENTRY);
functions = malloc(funcCount * sizeof(function));


for (DWORD i=0; i < size / sizeof(_IMAGE_RUNTIME_FUNCTION_ENTRY); i++) {

    BYTE* begin = baseAddress + entries[i].BeginAddress;
    BYTE* end = baseAddress + entries[i].EndAddress;

    BYTE* funcSize = entries[i].EndAddress - entries[i].BeginAddress;

    functions[i].begin = begin;
    functions[i].end = end;
    functions[i].num = i;
    functions[i].size = funcSize;

    BYTE check;
    ReadProcessMemory(hProcess, begin, &check, sizeof(BYTE), NULL);

    functions[i].firstByte = check;

    BYTE* unwindInfo = baseAddress + entries[i].UnwindInfoAddress;
    BYTE unwindResult;
    ReadProcessMemory(hProcess, unwindInfo, &unwindResult, sizeof(BYTE), NULL);

    functions[i].type = unwindResult;
}

return 0;
}

BOOL logo() {
    
    //aunt ansi came to town
        writeCon("\x1B[2J");
    
        writeCon("\x1B[2;20H");
        writeCon("\x1B[40;44m");
        writeCon("Debugger By Sleepy:\n                            v1.1.1\n");
    
        writeCon("\x1B[4;1H");

        for (int i = 0; i < 100; i++) {
            printf("+");
        }
        
        writeCon("\n");
        printf("\x1B[0m");
        
        return 0;
    }

// Getting Context of the desired thread ID
BOOL getThreads(DWORD *threadId) {
    HANDLE hThread;

    hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, threadId);
    if (hThread == NULL) {
        printf("Error: Unable to open thread. %lu\n", mygetlasterror());
        return TRUE;
    }

    SuspendThread(hThread);

    context.ContextFlags = CONTEXT_FULL | CONTEXT_AMD64;
    //setting conetext can help avoid detection
    if (GetThreadContext(hThread, &context)) {
        context.Dr6 = 0;
        context.Dr0 = 0xDEADBEEF;
        context.Dr1 = 1;
        context.Dr2 = 0xDEADBEEF;
        context.Dr3 = 0xDEADBEEF;
        SetThreadContext(hThread, &context);

        printf("\n\033[35m+-----------Registers-----------+\033[0m\n");
        printf("RIP: 0x%016llX\n", context.Rip);
        printf("RAX: 0x%016llX\n", context.Rax);
        printf("RBX: 0x%016llX\n", context.Rbx);
        printf("RCX: 0x%016llX\n", context.Rcx);
        printf("RDX: 0x%016llX\n", context.Rdx);
        printf("RSI: 0x%016llX\n", context.Rsi);
        printf("RDI: 0x%016llX\n", context.Rdi);
        printf("RSP: 0x%016llX\n", context.Rsp);
        printf("RBP: 0x%016llX\n", context.Rbp);
        printf("R8 : 0x%016llX\n", context.R8);
        printf("R9 : 0x%016llX\n", context.R9);
        printf("R10: 0x%016llX\n", context.R10);
        printf("R11: 0x%016llX\n", context.R11);
        printf("R12: 0x%016llX\n", context.R12);
        printf("R13: 0x%016llX\n", context.R13);
        printf("R14: 0x%016llX\n", context.R14);
        printf("R15: 0x%016llX\n", context.R15);
        
        printf("EFlags: 0x%08X\n", context.EFlags);

        printf("CS: 0x%04X\n", context.SegCs);
        printf("DS: 0x%04X\n", context.SegDs);
        printf("ES: 0x%04X\n", context.SegEs);
        printf("FS: 0x%04X\n", context.SegFs);
        printf("GS: 0x%04X\n", context.SegGs);
        printf("SS: 0x%04X\n", context.SegSs);

    } else {
        printf("Error: Unable to get thread context. %lu\n", mygetlasterror());
        return FALSE;
    }

    ResumeThread(hThread);
    CloseHandle(hThread);
    return TRUE;
}

MYPEB pbi;
WCHAR dllName[MAX_PATH] = {0};

int isStartup = 0;

typedef struct {
    uint64_t address;
    uint64_t textStart;
    uint64_t textEnd;
    uint64_t dataStart;
    uint64_t dataEnd;
    wchar_t dllName[MAX_PATH];
} RemoteDLLSectionInfo;

RemoteDLLSectionInfo remoteDLLInfo[500];

int currentRemoteDllCount = 0;

HASHMAP dllMap[1];

// Peb :)
BOOL GetPEBFromAnotherProcess(HANDLE hProcess, PROCESS_INFORMATION *thread, DWORD id) {
    
    // wow this fixed a lot, the list wasnt populated / moved this before PEB
    // wait for peb to load for new process only
    if (isStartup == 1) {
    Sleep(1000);
    }

    HMODULE hNtDll = GetModuleHandle("ntdll.dll");

    pNtQueryInformationProcess NtQueryInformationProcess = (pNtQueryInformationProcess)GetProcAddress(hNtDll, "NtQueryInformationProcess");
    PROCESS_BASIC_INFORMATION proc = {0};
    ULONG returnlen;

    NTSTATUS status = NtQueryInformationProcess(hProcess, ProcessBasicInformation, &proc, sizeof(PROCESS_BASIC_INFORMATION), &returnlen);
    if (status != 0) {
        return FALSE;
    }

    writeCon("\n\033[35m+-----------Startup-Info-----------+\033[0m\n");
    
    // storing global peb address
    peb.pebaddr = proc.PebBaseAddress;

    MY_PEB_LDR_DATA ldrData;
    if (!ReadProcessMemory(hProcess, proc.PebBaseAddress, &pbi, sizeof(pbi), NULL)) {
        printf("Failed to read PEB from the target process (Error %lu)\n", mygetlasterror());
        return FALSE;
    }

    printf("\n\x1b[92m[+]\x1b[0m process ID: %lu\n", (unsigned long)proc.UniqueProcessId);
    printf("\x1b[92m[+]\x1b[0m Peb address: 0x%p\t", proc.PebBaseAddress);

    void* heap = (unsigned char*)proc.PebBaseAddress + 0x30;
    void* realHeap = NULL;
    ReadProcessMemory(hProcess, heap, &realHeap, sizeof(realHeap), 0);

    peb.heap = realHeap;

    printf("\x1b[92m[+]\x1b[0m IsBeingDebugged: %lu\n", pbi.BeingDebugged);

    peb.BeingDebugged = pbi.BeingDebugged; //neat
    peb.params = pbi.ProcessParameters; //storing address

    // lol this comment 
    //remember even if its a Buffer in memory you have to read it to a WCHAR for storing like shown this is key
    RTL_USER_PROCESS_PARAMETERS parameters;
    struct myparams myparams;
    
    unsigned char SCRATCH[MAX_PATH];
    myparams.fullPath = SCRATCH;

    if (!ReadProcessMemory(hProcess, pbi.ProcessParameters, &parameters, sizeof(RTL_USER_PROCESS_PARAMETERS), NULL)) {
        printf("error reading params\n");
    } else {
        if (!ReadProcessMemory(hProcess, parameters.ImagePathName.Buffer, imagePath, parameters.ImagePathName.Length, NULL)) {
            printf("Error reading ImagePathName buffer\n");
        } else {
            wprintf(L"\x1b[92m[+]\x1b[0m Full Path: %ls\n", imagePath);
            myparams.fullPath = _wcsdup(imagePath);
        }
    }

    WCHAR cmd[MAX_PATH] = {0};
    if (!ReadProcessMemory(hProcess, parameters.CommandLine.Buffer, &cmd, parameters.CommandLine.Length, NULL)) {
        printf("error reading command line arguments\n");
        return FALSE;
    }

    wprintf(L"\x1b[92m[+]\x1b[0m Command Line: %ls\n", cmd);

    printf("\x1b[92m[+]\x1b[0m LDR Address: 0x%p\n", pbi.Ldr);

    size_t bytesread;
    if (!ReadProcessMemory(hProcess, (LPCVOID)pbi.Ldr , &ldrData, sizeof(ldrData), &bytesread)) {
            printf("error getting ldr, retry... %lu - %lu\n", mygetlasterror(), bytesread);
            return FALSE;
    }
    
    LIST_ENTRY* head = &ldrData.InLoadOrderModuleList;
    LIST_ENTRY* currentEntry = head->Flink;

    while (currentEntry != head) {
        
        DWORD bytes;
        MY_LDR_DATA_TABLE_ENTRY ldrEntry = {0};
        if (!ReadProcessMemory(hProcess, currentEntry, &ldrEntry, sizeof(MY_LDR_DATA_TABLE_ENTRY), &bytes)) {
            return 1;
        }

        WCHAR name[MAX_PATH] = {0};
        if (!ReadProcessMemory(hProcess, ldrEntry.FullDllName.Buffer, &name, ldrEntry.FullDllName.Length, NULL)) {
            return 1;
        }

        // Setting Global struct
        if (wcscmp(myparams.fullPath, name) == 0) {
        peb.Base = ldrEntry.DllBase;
        }

        // setting global ntdll
        if (wcsstr(name, L"ntdll.dll") != 0) {
            //printf("found ntdll\n");
            ntdllBase = ldrEntry.DllBase;
        }

        // Patching Infinite loop bug on some Windows versions
        if (ldrEntry.DllBase == 0x0) break;

        // Much cleaner than before
        wcscpy_s(modules[countModules].modName, MAX_PATH, name);
        modules[countModules].modAddress = ldrEntry.DllBase;

        getRemoteExports(hProcess, ldrEntry.DllBase, "", 1);
        countModules++;

        char out[128];
        wideToChar(name, out, ldrEntry.FullDllName.Length);
        insert(dllMap, &out, 0, ldrEntry.DllBase);

        // remote dll data struct
        checkRemoteDLL(hProcess, ldrEntry.DllBase, 0);
        for (int p=0; ; p++) {
            if (name[p] == 00 && name[p+1] == 00 && name[p+2] == 00) break;
            remoteDLLInfo[currentRemoteDllCount].dllName[p] = name[p];
        }

        currentRemoteDllCount++;

        if (countModules >= 299) break; // Proablably never will hit this MAX dlls

        currentEntry = ldrEntry.InLoadOrderLinks.Flink;
       
    }
        return 1;
    
    }

// Getting the security descriptor of a provided handle
BOOL GetSecurityDescriptor(HANDLE hObject) {

HMODULE hAdvapi32 = LoadLibrary("Advapi32.dll");
HMODULE hNtDll = GetModuleHandle("ntdll.dll");

int (*ZwQuerySecurityObject)() = GetProcAddress(hNtDll, "ZwQuerySecurityObject");

ULONG sdSize = 0;
NTSTATUS status = ZwQuerySecurityObject(hObject, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, NULL, sdSize, &sdSize);

PSECURITY_DESCRIPTOR pSD = (PSECURITY_DESCRIPTOR)malloc(sdSize);

status = ZwQuerySecurityObject(hObject, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, pSD, sdSize, &sdSize);

if (!NT_SUCCESS(status)) return 0;

printf("\x1b[92m[!]\x1b[0m retrieved the security descriptor!\n");

PSID ownerSID = NULL;
PACL dasl;
BOOL ownerDefaulted;
BOOL ownerDefaultedDasl;
BOOL daslPresent;

//getting owner
if (!GetSecurityDescriptorOwner(pSD, &ownerSID, &ownerDefaulted)) return FALSE;

//getting dacl
GetSecurityDescriptorDacl(pSD, &daslPresent, &dasl, &ownerDefaultedDasl);
if (daslPresent == FALSE) {
    printf("No group permissions set\n");
}

LPSTR daclOut;
ConvertSecurityDescriptorToStringSecurityDescriptor(pSD, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &daclOut, NULL);
printf("\x1b[92m[+]\x1b[0m DACL: %s\n", daclOut);

LPSTR sidstring;
if (!ConvertSidToStringSid(ownerSID, &sidstring)) return FALSE; 
printf("\x1b[92m[+]\x1b[0m SID: %s\n", sidstring);

char name[256];
char domain[256];
DWORD nameLen = sizeof(name);
DWORD domainLen = sizeof(domain);
SID_NAME_USE sidType;

PSID psdString = NULL;
ConvertStringSidToSidA(sidstring, &psdString);
if (!LookupAccountSidA(NULL, psdString, name, &nameLen, domain, &domainLen, &sidType)) {
    printf("Error looking up SID name and domain %lu\n", mygetlasterror());
}

printf("\x1b[92m[+]\x1b[0m NT %s\\%s\\\n", name, domain);

if (mystrcmp(name, "SYSTEM") == 0) {
    return 2;
}

free(pSD);
FreeLibrary(hAdvapi32);
return TRUE;
}

typedef struct {
    wchar_t name[128];
} LastProcesses;
LastProcesses lastproc[24];

// Listing all processes
int wslActive = 1;
int listProcesses(int numOfProcs, int silent) {
    
    int lastProcNum = 0;

    HMODULE hNtDll = GetModuleHandle("ntdll.dll");

    pNtQuerySystemInformation NtQuerySystemInformation = (pNtQuerySystemInformation)GetProcAddress(hNtDll, "NtQuerySystemInformation");
    if (!NtQuerySystemInformation) {
        return FALSE;
    }

    ULONG returnLen;
    NTSTATUS status = NtQuerySystemInformation(SystemProcessInformation, NULL, 0, &returnLen);
    if (status != STATUS_INFO_LENGTH_MISMATCH) {
        printf("Error 0x%X", status);
        return FALSE;
    }

    SYSTEM_PROCESS_INFORMATION* info = malloc(returnLen);

    status = NtQuerySystemInformation(SystemProcessInformation, info, returnLen, &returnLen);
    if (status != STATUS_SUCCESS) {
        printf("Error 2 0x%X", status);
        return FALSE;
    } 

    int procCount = 0;

    for (int i=0; ; i++) {

    if (!silent) {
    wprintf(L"\x1b[92m[+]\x1b[0m Image Name: %ls\n", info->ImageName.Buffer ? info->ImageName.Buffer : L"NULL, no image name\n");
    }
    
    //    wslActive = 1;  // set true if wsl is found for :wsl
    if (numOfProcs != 0 && procCount >= (numOfProcs - 20)) {

        if (lastProcNum <= 20) {

        int skip = 0;
        for (int p=0; p < 20; p++) {
            if (lastproc[p].name[0] == 00) break;
            if (wcscmp(lastproc[p].name, info->ImageName.Buffer) == 0) {
            skip = 1;
            break;
            }
        }

        if (skip == 0) {
        wcscpy(lastproc[lastProcNum++].name, info->ImageName.Buffer);
        }

        }
    }

    if (silent == 1) {
    procCount++;
    if (info->NextEntryOffset == 0) break;
    info = (SYSTEM_PROCESS_INFORMATION*)((BYTE*)info + info->NextEntryOffset);
    continue;
    }

    ULONG threadCount = info->NumberOfThreads;

    // info + 1 walks from process struct to thread struct
    PSYSTEM_THREAD_INFORMATION threads = (PSYSTEM_THREAD_INFORMATION)(info + 1);

    for (int i=0; i < info->NumberOfThreads; i++) {
        printf("Thread # %lu - ", threads[i].ClientId.UniqueThread);
    }

    printf("\n");


    printf("Number of Threads (process): %lu\n", info->NumberOfThreads);
    //printf("Next Entry offest: %lu\n", info->NextEntryOffset);
    printf("Handle count: %lu\n", info->HandleCount);
   // printf("Memory Usage: %llu\n", info->VirtualSize);
    printf("Process ID: %i\n", (int)info->UniqueProcessId);
    printf("result: %lu\n", i);
    printf("+++++++++++++++++++++++++++++++++++++++++++\n");
    procCount++;
    if (info->NextEntryOffset == 0) break;
    info = (SYSTEM_PROCESS_INFORMATION*)((BYTE*)info + info->NextEntryOffset); //loop through using next next entry offset
}
   
    if (silent == 0) {
    printf("\x1b[92m[+]\x1b[0m # of processes: %i\n", procCount);
    }

    return procCount;
}

// Getting CPU count and info
BOOL Getcpuinfo() {

          HMODULE hNtDll = GetModuleHandle("ntdll.dll");
    if (!hNtDll) {
        printf("Failed to load ntdll.dll\n");
        return FALSE;
    }

    pNtQuerySystemInformation NtQuerySystemInformation =
        (pNtQuerySystemInformation)GetProcAddress(hNtDll, "NtQuerySystemInformation");
    if (!NtQuerySystemInformation) {
        printf("Failed to get NtQueryInformationProcess\n");
        return FALSE;
    }

       ULONG returnLen;
    NTSTATUS status = NtQuerySystemInformation(SystemProcessorPerformanceInformation, NULL, 0, &returnLen);
    if (status != STATUS_INFO_LENGTH_MISMATCH) {
        printf("Error 0x%X", status);
        return FALSE;
    }

    SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION *spi = (SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION*)malloc(returnLen);

       status = NtQuerySystemInformation(SystemProcessorPerformanceInformation, spi, returnLen, &returnLen);
    if (NT_SUCCESS(status)) {
       printf("Loaded processor information:\n");
    } else {
        return FALSE;
    }

        int numProcessors = returnLen / sizeof(SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION);
    for (int i = 0; i < numProcessors; i++) {
        printf("CPU %d - Idle time: %lli\n", i, spi[i].IdleTime.QuadPart);
        printf("CPU %d - Kernel time: %lli\n", i, spi[i].KernelTime.QuadPart);
        printf("CPU %d - User time: %lli\n", i, spi[i].UserTime.QuadPart);
        printf("----------------------------------\n");
    }

    free(spi);

    return TRUE;

}

// hardware breakpoint
BOOL breakpoint(DWORD threadId, PVOID address, HANDLE hProcess) {

    printf("Address: %p\n", address);
    CONTEXT contextBreak;
    HANDLE hThread;
 
    hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION | PROCESS_SUSPEND_RESUME, FALSE, threadId);
    if (hThread == NULL) {
        printf("Error: Unable to open thread. %lu\n", mygetlasterror());
        return TRUE;
    }
/*
    HMODULE hNtdll = GetModuleHandle("ntdll.dll");

    typedef NTSTATUS (NTAPI *pNtProtectVirtualMemory)(
    HANDLE, PVOID*, PULONG, ULONG, PULONG
    );

    pNtProtectVirtualMemory NtProtectVirtualMemory = 
    (pNtProtectVirtualMemory)GetProcAddress(hNtdll, "NtProtectVirtualMemory");

//attempt to bypass error 5 damn it doesnt work yet!
ULONG size = 0x1000;
ULONG oldProtect;
NTSTATUS status = NtProtectVirtualMemory(hProcess, &address, &size, PAGE_EXECUTE_READWRITE, &oldProtect);

if (status == STATUS_ACCESS_VIOLATION) {
    printf ("error, cannot change memory protections\n");
}
//printf("status: %lu\n", status);

   if (SuspendThread(hThread) == -1) {
    printf("failed to suspend %lu\n", mygetlasterror());
    return FALSE;
   }
    
   // Helps with getting context maybe? idk you can remove probably
    Sleep(1000);

    //checking if thread is still active
    DWORD exitCode;
    GetExitCodeThread(hThread, &exitCode);
    if (exitCode == 259) {
        printf("259 - still running\n");
    } else {
    printf("exit code: %lu\n", exitCode);
    }

*/

   if (SuspendThread(hThread) == -1) {
    printf("failed to suspend %lu\n", mygetlasterror());
    return FALSE;
   }
    
    // Helps with getting context maybe? idk you can remove probably
    Sleep(1000);

    contextBreak.ContextFlags = CONTEXT_FULL | CONTEXT_AMD64;
    //setting conetext can help avoid detection
    if (GetThreadContext(hThread, &contextBreak)) {
        
        contextBreak.Dr1 = (DWORD64)(uintptr_t)address;
        contextBreak.Dr7 |= (1 << 2);  // Enable DR1
        contextBreak.Dr7 |= (3 << 20); // Break on execution
        contextBreak.Dr7 |= (0 << 22); // 1-byte breakpoint
        SetThreadContext(hThread, &contextBreak);

        printf("RIP: 0x%016llX\n", contextBreak.Rip);
        printf("RAX: 0x%016llX\n", contextBreak.Rax);
        printf("RBX: 0x%016llX\n", contextBreak.Rbx);
        printf("RCX: 0x%016llX\n", contextBreak.Rcx);
        printf("RDX: 0x%016llX\n", contextBreak.Rdx);
        printf("DR1: 0x%016llX\n", contextBreak.Dr1);

    } else {
        printf("Error: Unable to get thread context. %lu\n", mygetlasterror());
        return FALSE;
    }

    ResumeThread(hThread);

    CloseHandle(hThread);

    return TRUE;
}

// Get section info of a remote process
BOOL getVariables(DWORD procId, int startUp) {

HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, procId);
if (!hProcess) {
    printf("error opening process %lu\n", mygetlasterror());
    return FALSE;
}

if (startUp != 1) {
printf("base: %p\n", peb.Base);
}

//reading dos header
IMAGE_DOS_HEADER dh;
if (!ReadProcessMemory(hProcess, peb.Base, &dh, sizeof(IMAGE_DOS_HEADER), NULL)) {
    printf("error reading memory of process ID\n");
    return FALSE;
}

//checks for a valid PE file
if (dh.e_magic != IMAGE_DOS_SIGNATURE) {
    printf("error 3 %lu\n", mygetlasterror());
    return FALSE;
}

//getting nt headers
IMAGE_NT_HEADERS nt;
if (!ReadProcessMemory(hProcess, (BYTE*)peb.Base + dh.e_lfanew, &nt, sizeof(IMAGE_NT_HEADERS), NULL)) {
    printf("error reading NT headers from remote process\n");
    return FALSE;
}

//getting offset and starting a for loop to get all sections
DWORD sectionOffset = dh.e_lfanew + sizeof(IMAGE_NT_HEADERS);
IMAGE_SECTION_HEADER section;

if (startUp == 1) {
    codeRegions = malloc(sizeof(Regions));
    codeRegions->codeBounds = malloc(10 * sizeof(CodeRegion));

    for (int i=0; i < 10; i++) {
        codeRegions->codeBounds[i].end = 0;
        codeRegions->codeBounds[i].start = 0;
        codeRegions->codeBounds[i].name[0] = 0;
    }
}

//looping through
for (int i=0; i < nt.FileHeader.NumberOfSections; i++) {
 
if (!ReadProcessMemory(hProcess, (BYTE*)peb.Base + sectionOffset + (i * sizeof(IMAGE_SECTION_HEADER)), &section, sizeof(IMAGE_SECTION_HEADER), NULL)) {
    printf("Error reading section memory %lu", mygetlasterror());
    }

    BYTE* address = (BYTE*)peb.Base + section.VirtualAddress;
    if (startUp != 1) {
    printf("\x1b[92m[+]\x1b[0m Section: %s | Address: 0x%p | Size: %d\n", section.Name, (void*)address, section.SizeOfRawData);
    printf("\x1b[92m[+]\x1b[0m %s\n", (char*)section.Name);
    }


    if (startUp == 1) {
        // Just in case of overflow no more than 10
        if (i < 10) {
        codeRegions->codeBounds[i].start = address;
        void* end = (unsigned char*)address + section.Misc.VirtualSize;
        codeRegions->codeBounds[i].end = end;
        strcpy(codeRegions->codeBounds[i].name, section.Name);
        printf("Section:\t%s[%lu]\t0x%p-0x%p\n", codeRegions->codeBounds[i].name, section.Misc.VirtualSize, codeRegions->codeBounds[i].start, end);
        }

    }

    // GUI TRACKER
    if (isAPI == 1) {
        unsigned char tmphook[256];
        snprintf(&tmphook, 128, "%s - 0x%p\r\n", section.Name, (unsigned char*)address + section.VirtualAddress);
        sendOutputToGui(tmphook);
    }
    //

    char buffer[1000];
    if (!ReadProcessMemory(hProcess, (BYTE*)peb.Base + section.VirtualAddress, &buffer, sizeof(buffer), NULL)) {
        printf("Error reading data %lu\n", mygetlasterror());
    } else {
    for (int i = 0; i < sizeof(buffer); i++) {
    if (startUp != 1 && myisprint(buffer[i])) {  // Very useful to print only valid chars
    printf("%c ", buffer[i]);
    }
    }
    
    if (startUp != 1) printf("\n");

    // Mining
    if (section.Misc.VirtualSize > section.SizeOfRawData) {
    DWORD codeCaveSize = section.Misc.VirtualSize - section.SizeOfRawData;
    DWORD caveEntry = section.PointerToRawData + section.SizeOfRawData;

    printf("[!]Cave Found: %p - Size: %lu\n", (BYTE*)peb.Base + caveEntry, codeCaveSize);

    }
    if (startUp != 1) printf("++++++++++++++++++++++++++++++++++\n");
    }
    
}
return TRUE;
}

// Load a dll extention
BOOL Extensions(char* dllName) {
HANDLE hMod = LoadLibraryA(dllName);
if (!hMod) return FALSE;
printf("Extension loaded...\n");
fillPack(dllName, 0, hMod);
return TRUE;
} 

// Getting the resource Directory with an extention
int getRsrc(char* fileName) {
    typedef int (__stdcall RsrcWalk)(char* fileName);
    void* mem = LoadLibrary("rsrcWalk.dll");
    if (!mem) {
        writeCon("\nPlace rsrcWalk.dll into the working directory...\n");
        return 0;
    }
    RsrcWalk* walker = (RsrcWalk*)GetProcAddress(mem, "getRsrc");
    if (!walker) return 0;
    walker(fileName);
    fillPack("rsrc Walker", 0, mem);
    return 0;
}

typedef struct {
    void* address;
    long priority;
    unsigned long state;
} Threads;

__declspec(dllexport) Threads* thread;

DWORD threadid;
int alrAllocatedThreadStruct = 0;

// Get processes by name and return its ID 
DWORD GetProc(wchar_t* procName, DWORD procId) {

    if (alrAllocatedThreadStruct == 0) {
    thread = malloc(256 * sizeof(Threads));
    alrAllocatedThreadStruct = 1;
    }

    HMODULE hNtDll = GetModuleHandle("ntdll.dll");

    pNtQuerySystemInformation NtQuerySystemInformation = (pNtQuerySystemInformation)GetProcAddress(hNtDll, "NtQuerySystemInformation");

    ULONG returnLen;
    NTSTATUS status = NtQuerySystemInformation(SystemProcessInformation, NULL, 0, &returnLen);
    if (status != STATUS_INFO_LENGTH_MISMATCH) {
        printf("Error 0x%X", status);
        return FALSE;
    }

    SYSTEM_PROCESS_INFORMATION* info = malloc(returnLen);
    if (!info) {
        printf("failed to allocate memory\n");
    }

    status = NtQuerySystemInformation(SystemProcessInformation, info, returnLen, &returnLen);
     if (status != STATUS_SUCCESS) {
       printf("Error 2 0x%X", status);
       return FALSE;
    } 

    int procCount = 0;
    while(info) {

    // no "NULL" buffers
    if (info->ImageName.Buffer && info->ImageName.Length > 0) {
     
    //// If need procID and threadID from name
    if (procName != NULL && wcscmp(info->ImageName.Buffer, procName) == 0) {

        ULONG threadCount = info->NumberOfThreads;

        // info + 1 walks from process struct to thread struct
        PSYSTEM_THREAD_INFORMATION threads = (PSYSTEM_THREAD_INFORMATION)(info + 1);

        for (int i=0; i < info->NumberOfThreads; i++) {
        if (i >= 254) break;
        thread[i].address = threads[i].ClientId.UniqueThread;
        thread[i].priority = threads[i].Priority;
        thread[i].state = threads[i].ThreadState;
        }

        if (info->NumberOfThreads+1 <= 254) {
        thread[info->NumberOfThreads+1].state = 999;        // Delimiter
        } 

        threadid = threads[0].ClientId.UniqueThread;
        //printf("%lu\n", info->UniqueProcessId);
        uint64_t returnID = info->UniqueProcessId;
        return returnID;
    }

    //// If need thread Id from procID
    if (procId != 0 && procName == NULL && procId == info->UniqueProcessId) {

        ULONG threadCount = info->NumberOfThreads;
        // info + 1 walks from process struct to thread struct
        PSYSTEM_THREAD_INFORMATION threads = (PSYSTEM_THREAD_INFORMATION)(info + 1);

        for (int i=0; i < info->NumberOfThreads; i++) {
        if (i >= 254) break;
        thread[i].address = threads[i].ClientId.UniqueThread;
        thread[i].priority = threads[i].Priority;
        thread[i].state = threads[i].ThreadState;
        }

        if (info->NumberOfThreads+1 <= 254) {
        thread[info->NumberOfThreads+1].state = 999;        // Delimiter 
        }

        threadid = threads[0].ClientId.UniqueThread;
        //threadid = threads[info->NumberOfThreads - (info->NumberOfThreads - 1)].ClientId.UniqueThread;
        return 0;
    }
}



    //wprintf(L"\x1b[92m[+]\x1b[0m Image Name: %ls\n", info->ImageName.Buffer ? info->ImageName.Buffer : L"NULL, no image name\n");
    //printf("Number of Threads (process): %lu\n", info->NumberOfThreads);
    //printf("Next Entry offest: %lu\n", info->NextEntryOffset);
    //printf("Handle count: %lu\n", info->HandleCount);
   // printf("Memory Usage: %llu\n", info->VirtualSize);
    //printf("Process ID: %i\n", (int)info->UniqueProcessId);
    //printf("+++++++++++++++++++++++++++++++++++++++++++\n");
    procCount++;
    if (info->NextEntryOffset == 0) break;
    info = (SYSTEM_PROCESS_INFORMATION*)((BYTE*)info + info->NextEntryOffset); //loop through using next next entry offset
}
   
   // printf("\x1b[92m[+]\x1b[0m # of processes: %i\n", procCount);

    return 0;
}

#define NOTHREADNUM 999
int printThreadInfo(int getReg, int threadNum) {
    for (int i=0; i < 256; i++) {
        if (thread[i].state == NOTHREADNUM) break;  // Last entry is 999
        if (threadNum == NOTHREADNUM) printf("[%lu] Thread # %lu\tPriority: %lu\tState: %lu\n", i, (DWORD)thread[i].address, thread[i].priority, thread[i].state);
        if (i == threadNum) return thread[i].address;
        if (getReg != 1) continue;
        getThreads(thread[i].address);
        writeCon("Press Enter to continue\n");
        getchar();
    }
}

// Getting files signature
int getSignature(wchar_t* readFile) {

FILE* file = _wfopen(readFile, L"rb");
if (!file) {
    writeCon("error\n");
    return 1;
}

//wprintf(L"%ws\n", readFile);
fseek(file, 0, SEEK_END);
size_t size = ftell(file);
fseek(file, 0, SEEK_SET);

BYTE* buff = malloc(size);

if (!fread(buff, 1, size, file )) {
    printf("Failed to read\n");
    return 1;
 }

PIMAGE_DOS_HEADER dh = (PIMAGE_DOS_HEADER)buff;
if (dh->e_magic != IMAGE_DOS_SIGNATURE) {
    printf("Invalid MZ sig\n");
    return 1;
}

PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)dh + dh->e_lfanew);
if (nt->Signature != IMAGE_NT_SIGNATURE) {
    return 1;
}


PIMAGE_OPTIONAL_HEADER oh = &nt->OptionalHeader;

if (oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress == 0) {
    writeCon("Does not have any imports.\n");
    return 1;
}

DWORD secOffset = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress;
LPWIN_CERTIFICATE id = (LPWIN_CERTIFICATE)(buff + secOffset);

if (secOffset == 0) {
    writeCon("No signature.\n");
    return 1;
}


printf("Signature:\n-----------\n");

for (int i=0; i < id->dwLength; i++) {
printf("%02X ", id->bCertificate[i]);
// Learned this 
if ((i + 1) % 16 == 0) printf("\n");
}

printf("+++++++++++++++++++++++++++++++++\n");
return 0;
}

BOOL cfgCheck(wchar_t* readFile) {

FILE* file = _wfopen(readFile, L"rb");

fseek(file, 0, SEEK_END);
size_t size = ftell(file);
fseek(file, 0, SEEK_SET);

BYTE* buff = malloc(size);

if (!fread(buff, 1, size, file )) {
    printf("error\n");
    return 1;
 }

PIMAGE_DOS_HEADER dh = (PIMAGE_DOS_HEADER)buff;
if (dh->e_magic != IMAGE_DOS_SIGNATURE) {
    printf("Invalid PE file\n");
    return 1;
}

PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)dh + dh->e_lfanew);
if (nt->Signature != IMAGE_NT_SIGNATURE) {
    printf("error 2\n");
    return 1;
}

PIMAGE_OPTIONAL_HEADER oh = &nt->OptionalHeader;

PIMAGE_LOAD_CONFIG_DIRECTORY64  id = (PIMAGE_LOAD_CONFIG_DIRECTORY64)VAFromRVA(nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress, nt, buff);

if (!id) {
    return 1;
}

if (id->GuardFlags != 0) {
    wprintf(L"CFG protections FOUND on - %ws\n", readFile);
    if (id->GuardFlags == 0x00417500) {
        writeCon("XFG enabled\n");
    }
} else {
    wprintf(L"*No CFG detected on - [%ws]*\n", readFile);
}

return 0;
}

// DLL check
BOOL isDLL = 0;
// Getting DLL exports
BOOL dllExports(wchar_t* path) {

// wide load
HMODULE hMod = LoadLibraryExW(path, NULL, 0);
if (!hMod) {
    printf("Wrong path...\n");
    return 1;
}

PIMAGE_DOS_HEADER dh = (PIMAGE_DOS_HEADER)hMod;
if (dh->e_magic != IMAGE_DOS_SIGNATURE) {
    printf("error 3\n");
    return 1;
}


PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)dh + dh->e_lfanew);
if (nt->Signature != IMAGE_NT_SIGNATURE) {
    printf("error 2\n");
    return 1;
}


PIMAGE_OPTIONAL_HEADER oh = &nt->OptionalHeader;

PIMAGE_DATA_DIRECTORY exportDataDir = &oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

PIMAGE_EXPORT_DIRECTORY exportDir = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)oh->ImageBase + exportDataDir->VirtualAddress);


int functionNum = 0;
DWORD* nameRVAs = (DWORD*)((BYTE*)oh->ImageBase + exportDir->AddressOfNames);
for (size_t i = 0; i < exportDir->NumberOfNames; i++) {
    functionNum++;
    printf("%i: ", functionNum);
    printf("Function: %s\n", (char*)oh->ImageBase + nameRVAs[i]);
}

printf("# of functions: %lu\n", exportDir->NumberOfFunctions);
printf("address of functions: 0x%p\n", (void*)exportDir->AddressOfFunctions);
printf("Image base: 0x%p\n", (void*)oh->ImageBase);


return 0;
}

// Getting DLL imports
BOOL dllImports(wchar_t* path) {

HMODULE hMod = LoadLibraryExW(path, NULL, 0);
if (!hMod) {
    printf("Wrong path...\n");
    return 1;
}

PIMAGE_DOS_HEADER dh = (PIMAGE_DOS_HEADER)hMod;
if (dh->e_magic != IMAGE_DOS_SIGNATURE) {
    return 1;
} else {
    printf("Valdid PE file: %x\n", dh->e_magic);
}

PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)dh + dh->e_lfanew);
if (nt->Signature != IMAGE_NT_SIGNATURE) {
    return 1;
}

PIMAGE_OPTIONAL_HEADER oh = &nt->OptionalHeader;

if (oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress == 0) {
    printf("Does not have any imports.\n");
    return 1;
}

PIMAGE_IMPORT_DESCRIPTOR id = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)oh->ImageBase + oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);

while (id->Name != 0) {
    printf("Import: %s\n", (char*)oh->ImageBase + id->Name);
    printf("Characteristics: %X\n", id->Characteristics);
    id++; // Move to the next one
}

return 0;
}

// Getting Token Information like SID and groups
int getTokenInfo(HANDLE newToken) {

typedef struct _TOKEN_GROUPS {
    DWORD GroupCount;
    SID_AND_ATTRIBUTES Groups[ANYSIZE_ARRAY];
} TOKEN_GROUPS, *PTOKEN_GROUPS;

TOKEN_GROUPS* group;
DWORD size = 0;
            
GetTokenInformation(newToken, 2, 0, 0, &size);
group = (TOKEN_GROUPS*)malloc(size);

if (!GetTokenInformation(newToken, 2, group, size, &size)) {
    printf("Error %lu\n", mygetlasterror());
    return 0;
}

printf("Group Count: %lu\n", group->GroupCount);
for (int i=0; i < group->GroupCount; i++) {
    printf("Attributes: %p\n", group->Groups[i].Attributes);

    LPSTR sidstring;
    ConvertSidToStringSid(group->Groups[i].Sid, &sidstring);

    if (mystrcmp(sidstring, "S-1-16-16384") == 0) {
        TOKEN_TYPE type;
        DWORD size;
        if (GetTokenInformation(newToken, TokenType, &type, sizeof(type), &size)) {
            
            if (type == TokenPrimary) {
               printf("Token is PRIMARY\n");
            } else if (type == TokenImpersonation) {
               printf("Token is IMPERSONATION\n");   
            }

            printf("SID: %s\n", sidstring);

        }
    }                   
}
return 1;
}

HANDLE hProcess;
// Get Handles from remote process
BOOL dumpHandle(ULONG_PTR procNum, void* hProcess) {

typedef long (__stdcall *NtQueryObject_t)(
    void*               Handle,
    unsigned long       ObjectInformationClass,
    void*               ObjectInformation,
    unsigned long       ObjectInformationLength,
    unsigned long*      ReturnLength
);

typedef struct {
    UNICODE_STRING TypeName;
} OBJECT_TYPE_INFORMATION;

HANDLE hNtdll = GetModuleHandle("ntdll.dll");

NtQueryObject_t Query = (NtQueryObject_t)GetProcAddress(hNtdll, "NtQueryObject");
pNtQuerySystemInformation NtQuerySystemInformation = (pNtQuerySystemInformation)GetProcAddress(hNtdll, "NtQuerySystemInformation");

ULONG retlen = 0;

// 64 is for Handles system wide enumeration
NTSTATUS status = NtQuerySystemInformation(64, NULL, 0, &retlen);
    if (status != STATUS_INFO_LENGTH_MISMATCH) {
        printf("Error 0x%X", status);
        return 1;
    }

    //Global set
    SYSTEM_HANDLE_INFORMATION_EX* handles = NULL;

    // loop to get entire retlen becuase handles update a lot
    while (status == STATUS_INFO_LENGTH_MISMATCH) {
    handles = (SYSTEM_HANDLE_INFORMATION_EX*)malloc(retlen + 1000);
    status = NtQuerySystemInformation(64, handles, retlen, &retlen);
    printf("%lu\n", retlen);
    if (status == STATUS_INFO_LENGTH_MISMATCH) {
        free(handles);
    }
    }

    for (ULONG_PTR i=0; i < handles->NumberOfHandles; i++) {
     SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX data = handles->Handles[i];

     // Compare
    if (procNum == data.UniqueProcessId) {
        
         printf("PID: %llu | Handle: 0x%llX | Type: %hu\n", (unsigned long long)data.UniqueProcessId, (unsigned long long)data.HandleValue, data.ObjectTypeIndex);
         
         HANDLE local = NULL; 
         if (!DuplicateHandle(hProcess, (HANDLE)data.HandleValue, GetCurrentProcess(), &local, 0, FALSE, DUPLICATE_SAME_ACCESS)) continue;

         unsigned char buffer[250];
         OBJECT_TYPE_INFORMATION* obj = (OBJECT_TYPE_INFORMATION*)buffer;
         Query(local, ObjectTypeInformation, obj, sizeof(buffer), NULL);
         
         wprintf(L"%ws\n", obj->TypeName.Buffer);

         if (wcscmp(obj->TypeName.Buffer, L"Process") == 0 && hProcess != NULL) {
            printf("PID: %llu | Handle: 0x%llX | Type: %hu\n", (unsigned long long)data.UniqueProcessId, (unsigned long long)data.HandleValue, data.ObjectTypeIndex);
            printf("mask: %p\n", data.GrantedAccess);

            HANDLE token = NULL;
            if (!OpenProcessToken(local, TOKEN_DUPLICATE, &token)) {
                printf("Token cannot be opened %lu\n", mygetlasterror());
                continue;
            }

            if (!getTokenInfo(token)) continue;

            printf("Token can be duplicated through Process handle\n");

        }
         
        if (wcscmp(obj->TypeName.Buffer, L"Token") == 0 && hProcess != NULL) {
            printf("PID: %llu | Handle: 0x%llX | Type: %hu\n", (unsigned long long)data.UniqueProcessId, (unsigned long long)data.HandleValue, data.ObjectTypeIndex);
            printf("mask: %p\n", data.GrantedAccess);

            HANDLE newToken;
            if (!DuplicateTokenEx(
            local,
            TOKEN_ALL_ACCESS,
            NULL,
            SecurityImpersonation,
            TokenPrimary,
            &newToken)) {
            printf("DuplicateTokenEx failed: %lu\n", mygetlasterror());
            continue;
            } 

            if (!getTokenInfo(newToken)) continue;

            printf("New token handle can be Impersonated: %p\n", local);
        }         
    }      
}
printf("Done\n");
return TRUE;
}

// Dump teb
BOOL getTEBExtention(HANDLE hProcess, HANDLE thread) {

    typedef int(__stdcall* pGetTeb)(HANDLE, HANDLE);

    void* hMod = LoadLibraryA("teb.dll");

    if (!hMod) {
        printf("Place teb.dll into the current directory\n");
        return TRUE;
    }

    fillPack("Teb Ext", 0, hMod);
    pGetTeb getTeb = (pGetTeb)GetProcAddress(hMod, "getTEB");

    if (!getTeb) return 0;

    // HANDLE handle = GetCurrentThread();
    // HANDLE prochandle = GetCurrentProcess();

    getTeb(hProcess, thread);


}

// not going to explain this one lol
BOOL checkFordotNet(void* hProcess) {
    
BYTE* baseAddress = peb.Base;

if (peb.Base == 0) return 1;

//reading dos header
IMAGE_DOS_HEADER dh;
if (!ReadProcessMemory(hProcess, baseAddress, &dh, sizeof(IMAGE_DOS_HEADER), NULL)) {
    printf("error reading memory of process ID\n");
   return 1;
}

//checks for a valid PE file
if (dh.e_magic != IMAGE_DOS_SIGNATURE) {
    return 1;
}

//getting nt headers
IMAGE_NT_HEADERS64 nt;
if (!ReadProcessMemory(hProcess, (BYTE*)baseAddress + dh.e_lfanew, &nt, sizeof(IMAGE_NT_HEADERS), NULL)) {
    printf("error reading NT headers from remote process\n");
    return 1;
}

//optional headers
IMAGE_OPTIONAL_HEADER oh;
if (!ReadProcessMemory(hProcess, (BYTE*)baseAddress + dh.e_lfanew + offsetof(IMAGE_NT_HEADERS, OptionalHeader), 
                       &oh, sizeof(IMAGE_OPTIONAL_HEADER), NULL)) {
    printf("Error reading Optional Header\n");
    return 1;
}

DWORD rva = oh.DataDirectory[14].VirtualAddress;
DWORD ohSize = oh.DataDirectory[14].Size;

if (rva != 0) {
    printf("Is a .Net app\tCLR Entry: %p\n", (BYTE*)(baseAddress + rva));
  } else {
    printf("Is not a .Net app\n");
  }

   // Will add clr stuff

}

char* ip_to_string(DWORD addr, char* ip) { 
    unsigned char a = (addr      ) & 0xFF;
    unsigned char b = (addr >>  8) & 0xFF;
    unsigned char c = (addr >> 16) & 0xFF;
    unsigned char d = (addr >> 24) & 0xFF;

    sprintf(ip, "%u.%u.%u.%u", a, b, c, d);
    return 0;
}

// IP_ADAPTER_ADDRESSES_LH
int getadapterInfo(void* hMod, unsigned long index) {

    int (*getperadapterinfo)() = GetProcAddress(hMod, "GetPerAdapterInfo");
    int sizea = 0;
    getperadapterinfo(index, 0, &sizea);

    unsigned char* buff = malloc(sizea);

    getperadapterinfo(index, buff, &sizea);

    if (((unsigned char*)buff)[24] == 00) return 0;

    for (int i=0; i < sizea; i++) {
        printf("%02X ", ((unsigned char*)buff)[i]);
    }
    printf("\n");

    printf("%s\n", &((unsigned char*)buff)[24]);
    printf("%s\n", &((unsigned char*)buff)[40]);

    free(buff);
    return 0;
}

int checkTcp(long pid) {
    
    writeCon("Getting Tcp data...\n");

    void* hMod = LoadLibrary("IPHLPAPI.DLL");
    int (*gettcptable)() = GetProcAddress(hMod, "GetExtendedTcpTable");

    MIB_TCPTABLE_OWNER_PID* table;
    DWORD size = 0;
    gettcptable(NULL, &size, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);

    table = (MIB_TCPTABLE_OWNER_PID*)malloc(size);

    if (gettcptable(table, &size, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
        for (int i=0; i < table->dwNumEntries; i++) {
            
            MIB_TCPROW_OWNER_PID data = table->table[i];

            char ip[16];
            ip_to_string(data.dwLocalAddr, &ip);

            char ipRemote[16];
            ip_to_string(data.dwRemoteAddr, &ipRemote);

            printf("%s[%lu] -> %s[%lu]\tState <%lu>\t ", ip, data.dwLocalPort, ipRemote, data.dwRemotePort, data.dwState);
            printf("%lu\n", data.dwOwningPid);

        }
    }

    int (*GetAdaptersAddresses)() = GetProcAddress(hMod, "GetAdaptersAddresses");

    int adaptSize = 0;
    GetAdaptersAddresses(0, 0, 0, 0, &adaptSize);
    
    unsigned char* adaptbuff = malloc(adaptSize);
    GetAdaptersAddresses(0, 0, 0, adaptbuff, &adaptSize);

    for (int i=0; ; i++) {
    printf("ADAPTER #%lu\n", i);
    printf("%s\n", *(unsigned long long**)&(((unsigned char*)adaptbuff)[16])); //name
    getadapterInfo(hMod, *(DWORD*)&((unsigned char*)adaptbuff)[4]);                  //index

    if (*(unsigned long long**)&(((unsigned char*)adaptbuff)[8]) == 00) break; //next
    adaptbuff = *(unsigned long long**)&(((unsigned char*)adaptbuff)[8]);
    }

    free(table);
    FreeLibrary(hMod);
    return 0;
}

BOOL getCpuPower() {
    
    HANDLE hNtdll = GetModuleHandle("ntdll.dll");

    typedef ULONG (NTAPI *EtwpGetCpuSpeed_t)(PULONG, PULONG);

    EtwpGetCpuSpeed_t speed = (EtwpGetCpuSpeed_t)GetProcAddress(hNtdll, "EtwpGetCpuSpeed");

    if (!speed) {
        perror("error\n");
        return 0;
    }
    
    ULONG num;
    DWORD check;
    
    speed(&num, &check);

    printf("CPU Speed: %.3f GHz\n", num / 1000.0);

    if (check == 231) {
    printf("check: %lu - Running\n", check);
    } else if (check == 0) {
    printf("check: %lu - OK\n", check);
    } else {
    printf("check: %lu - STATUS\n", check);
    }
    

    return 0;

}

SHELLEXECUTEINFOW sei = {
    .cbSize = sizeof(SHELLEXECUTEINFOW),
    .fMask = SEE_MASK_FLAG_NO_UI,
    .hwnd = NULL,
    .lpVerb = L"open",
    .lpFile = L"https:////github.com//sleepyG8//Remote-Debugger",
    .lpParameters = NULL,
    .lpDirectory = NULL,
    .nShow = SW_SHOWNORMAL,
    .hInstApp = NULL,
    .lpIDList = NULL,
    .lpClass = NULL,
    .hkeyClass = NULL,
    .dwHotKey = 0,
    .hIcon = NULL,
    .hProcess = NULL
};

BOOL docs() {

if (ShellExecuteExW(&sei)) {
    wprintf(L"Browser launched successfully.\n");
} else {
    wprintf(L"Failed to launch browser. Error: %lu\n", mygetlasterror());
}
}

BOOL printHelp() {

    writeCon("\n===== Debugger Usage =====\n");
    writeCon("-- Registers & Breakpoints --\n");
                                    
    writeCon("!reg      - Print process registers\n");
    
    writeCon("!getreg   - Print registers at current memory location\n");
    
    // writeCon("!break    - Set a breakpoint and read registers\n");
    
    // writeCon("!cc       - int3 break at a function address\n");

    // writeCon("!ccraw    - Break at a supplied address\n");

    writeCon("!bp       - Set a breakpoint on an address\n");

    writeCon("!grid     - Create a breakpoint grid (Must create grid.txt file)\n");

    writeCon("!write    - Write to a Address ex. CC\n");

    writeCon("!threads  - Get all threads\n");

    writeCon("!swap     - Swap thread by entry #\n");

    writeCon("\n-- Memory & Data Inspection --\n");
    
    writeCon("!dump     - Dump a raw address (retry if ERROR_ACCESS_DENIED)\n");

    writeCon("!bgrep    - Scan for a pattern you supply\n");

    writeCon("!lastdump - Get dump history\n");

    writeCon("!disasm   - Disassemble the function boundaries\n");

    writeCon("!rel      - Resolve rip relative calls\n");

    writeCon("!rebuild  - Rebuild memory of an address into a PE (extracting code)\n");

    writeCon("!sub      - Dump bytes before Address (Use for RIP)\n");

    writeCon("!func     - List all function boundaries\n");

    writeCon("!jmp      - Get all calls and jumps\n");

    writeCon("!sw       - Walk the current threads stack\n");

    writeCon("!pebscan  - Scan for peb access\n");

    writeCon("!pointers - Dump all pointers from .data\n");

    writeCon("!hot      - Get HOT addresses\n");
    
    writeCon("!mbi      - Get MBI info (only for unprotected processes)\n");
    
    writeCon("!bit      - Display Bitfield data - PPL check\n");
    
    writeCon("!var      - Display section data\n");
    
    writeCon("!veh      - VEH Info\n");
    
    writeCon("!imports  - Get Remote Imports\n");
    
    writeCon("!entry    - Get entry address\n");

    writeCon("!dllcheck - walk remote DLL sections\n");

    writeCon("!dllexp   - Check remote DLLs exports (Also pulls sycall nums from ntdll)\n");
    
    writeCon("!wor      - Walker object ranger - Object scanner\n");

    writeCon("!hooked   - View all hooked functions\n");

    writeCon("!heap     - Dump heap\n");

    writeCon("!static   - Disasm a file from Disk\n");

    writeCon("!rsrc     - Get resource data of file on disk\n");

    writeCon("!net      - Check for .Net\n");

    writeCon("!mz       - Find dlls(Alt)\n");

    writeCon("!rx       - Disasm(Alt)\n");

    writeCon("!tls      - Dump extended tls info\n");

    writeCon("!rift     - Diff snapshots (Provide a .slp file using !save)\n");

    writeCon("!stubs    - Dump syscall stubs\n");

    writeCon("!slots     - Dump TLS Slots\n");

    writeCon("!diffDisk - Diff ntdll in mem with disk\n");

    writeCon("\n-- GUI Related Things --\n");
    writeCon("!fuzz     - A GUI fuzzer\n");
    writeCon("!windows  - Print text from connected process\n");
    
    writeCon("\n-- Process & System Info --\n");
    
    writeCon("!proc     - Display all running processes\n");
    
    writeCon("!cpu      - Display CPU data per processor\n");
    
    writeCon("!attr     - Retrieve object attributes\n");
    
    writeCon("!peb      - Display PEB details\n");
    
    writeCon("!params   - Show process parameters (debug status & path)\n");
    
    writeCon("!gsi      - Get System Info\n");
    
    writeCon("!cfg      - Check for CFG\n");

    writeCon("!guts     - Get Loader Internals\n");
    
    writeCon("!sig      - Get signature\n");
    
    writeCon("!pwr      - Check CPU GHz\n");

    writeCon("!reggie   - Dump registry\n");
    
    writeCon("!handles & !handlesEx  - Dump Handles\n");

    writeCon("!vendor   - Get CPU vendor\n");

    writeCon("!dll       - List all loaded modules\n");

    writeCon("!bound     - List loader critical modules\n");

    writeCon("!rift      - Diff with previous .slp state file\n");

    writeCon("!tcp       - Get active tcp connections\n");

    writeCon("!tick      - Get Process Uptime\n");

    writeCon("!lastsyscall\t- Get last syscall per thread\n");

    writeCon("!print     - Print a memory region + disasm\n");

    writeCon("\n-- Kernel Shit (Requires glass.sys) --\n");    
    writeCon("[!] Anything starting with # reads kernel memory\n");
    writeCon("!kdump      - Dump usermode memory using the kernel\n");
    writeCon("#kbase      - Get the kernels base address\n");
    writeCon("#kdump      - Dump kernel memory\n");

    writeCon("\n-- Motherships (Multi-Session) --\n");
    writeCon("!ms start\t -Start a session by procName\n!ms\t\t -Send a Command to another session\n!ms last\t -Connect to last 20 processes\n");

    // Terminate
    // modules
    // kernel reads*
    // writes
    writeCon("\n-- General Commands --\n");
    
    writeCon("clear       - Clear the console screen\n");
    
    writeCon("exit        - Terminate debugging session\n");
    
    writeCon("kill        - Close the debugged process\n");
    
    writeCon("help        - Display additional commands\n");
    
    writeCon("!ext        - Load extension (DLL)\n");

    writeCon(":wsl        - Drop into running wsl cmd line\n");

    writeCon(":cmd        - Drop into cmd.exe\n");

    writeCon("!edit       - Extention editor + assembler\n");
    
    writeCon("docs        - Go to documentation online\n");

    writeCon("!save       - Save debugging session to out.slp\n");

    writeCon("!packs      - List Active Extententions\n");

    writeCon("!unload     - Unload an extention by name\n");

    writeCon("start clip  - start clip disasm shortcut\n");

    writeCon("?[Command]  - Get Info on a command\n");

    writeCon("0x????????  - Send an address and get info\n");

    writeCon("Commandline Accepts: Imports, exports, dlls, addresses\n");

    writeCon("\n[!][Extras]\n!pebPatch          - patch glyphs peb\n");

    writeCon("!duo               - Connect to windbg\n");

    writeCon("??                 - Dump a random function\n");

    writeCon("!sonify            - Listen to the code (Ear Warning)\n");

    writeCon("!ask               - Ask a local model\n");

    writeCon("/gestures          - Toggle on gestures\n");

    writeCon("!email             - share a dump (Threat Hunting)\n");

    writeCon("==============================\n");
}

BOOL samedata = FALSE;
char *LastData = NULL;

unsigned char* clipBoard() {

    //printf("%lu", samedata);
    if (IsClipboardFormatAvailable(CF_TEXT)) {

        HANDLE hData = GetClipboardData(CF_TEXT);
  
        if (hData == NULL) {
            printf("error\n");
             return FALSE;
            }
  
            unsigned char *clipData = (char*)GlobalLock(hData);
  
            //printf("%s and %s\n", LastData, clipData);
  
            if (LastData == NULL || mystrcmp(LastData, clipData) != 0) {
                //printf("Its diff Lastdata %s\n", LastData);
                samedata = FALSE;
             } else {
               //printf("Its the same %s\n", LastData);
               samedata = TRUE;
            }


            if (clipData != NULL && !samedata) {
                LastData = strdup((char*)clipData);
                GlobalUnlock(hData);
                return (unsigned char *)clipData;
            
            } else {
                LastData = strdup(clipData);
                GlobalUnlock(hData);
                return "nope";
            }

}
}

DWORD WINAPI clipThread(LPVOID lpParam) { 

while (1) {

        Sleep(300);


    if (OpenClipboard(NULL)) {
                                   
        unsigned char* clipData = clipBoard();

        ULONGLONG addr = 0;
        if (sscanf((const char*)clipData, "%llx", &addr) != 1 || addr == 0) {    
            CloseClipboard();           
            continue;
        }

        if (mystrcmp(clipData, "nope") == 0) {
            CloseClipboard();
            continue;
        };
         
        // Address check
        
        if (strncmp(clipData, "0x", 2) == 0 && mystrlen(clipData) < 50) {
        
            printf("Printing from clipboard...\n");
            readRawAddr(lpParam, addr, 20, 0, 0);
        
        }
                                         
        CloseClipboard();
                    
    }
   
}
}

BOOL checkRemoteDLL(HANDLE hProcess, PVOID base, int size2read) {

if (base) {
    ntdllBase = base;
}

//reading dos header
IMAGE_DOS_HEADER dh;
if (!ReadProcessMemory(hProcess, ntdllBase, &dh, sizeof(IMAGE_DOS_HEADER), NULL)) {
    printf("error reading memory of process ID\n");
   return FALSE;
}

//checks for a valid PE file
if (dh.e_magic != IMAGE_DOS_SIGNATURE) {
    printf("error 3 %lu\n", mygetlasterror());
    return FALSE;
} else if (size2read != 0) {
    printf("\x1b[92m[+]\x1b[0m Valid PE file: YES-%x\n", dh.e_magic);
}

//getting nt headers
IMAGE_NT_HEADERS nt;
if (!ReadProcessMemory(hProcess, (BYTE*)ntdllBase + dh.e_lfanew, &nt, sizeof(IMAGE_NT_HEADERS), NULL)) {
    printf("error reading NT headers from remote process\n");
    return FALSE;
}

//getting offset and starting a for loop to get all sections
DWORD sectionOffset = dh.e_lfanew + sizeof(IMAGE_NT_HEADERS);
IMAGE_SECTION_HEADER section;

//looping through
for (int i=0; i < nt.FileHeader.NumberOfSections; i++) {

    
if (!ReadProcessMemory(hProcess, (BYTE*)ntdllBase + sectionOffset + (i * sizeof(IMAGE_SECTION_HEADER)), &section, sizeof(IMAGE_SECTION_HEADER), NULL)) {
    printf("Error reading section memory %lu", mygetlasterror());
    }

    BYTE* address = (BYTE*)ntdllBase + section.VirtualAddress;

    if (size2read != 0) {
    printf("\x1b[92m[+]\x1b[0m %s\n", (char*)section.Name);
    printf("\x1b[92m[+]\x1b[0m Section: %s | Address: 0x%p | Size: %d\n", section.Name, (void*)address, section.SizeOfRawData);
    }

    if (mystrcmp(section.Name, ".text") == 0 && size2read == 0) {
        uint64_t start = (BYTE*)ntdllBase + section.VirtualAddress;
        uint64_t end = (BYTE*)ntdllBase + section.VirtualAddress + section.SizeOfRawData;
        remoteDLLInfo[currentRemoteDllCount].address = (uint64_t)address;
        remoteDLLInfo[currentRemoteDllCount].textStart = start;
        remoteDLLInfo[currentRemoteDllCount].textEnd = end;
        continue;
    }

    if (mystrcmp(section.Name, ".data") == 0 && size2read == 0) {
        uint64_t start = (BYTE*)ntdllBase + section.VirtualAddress;
        uint64_t end = (BYTE*)ntdllBase + section.VirtualAddress + section.SizeOfRawData;
        remoteDLLInfo[currentRemoteDllCount].dataStart = start;
        remoteDLLInfo[currentRemoteDllCount].dataEnd = end;
        continue;
    }

    if (size2read != 0) {   // only do if size is set

    char* buffer = malloc(section.SizeOfRawData);
    if (!ReadProcessMemory(hProcess, (BYTE*)ntdllBase + section.VirtualAddress, buffer, section.SizeOfRawData, NULL)) {
        printf("Error reading data %lu\n", mygetlasterror());
    } else {
        for (int i = 0; i < size2read; i++) {
            if (myisprint(buffer[i])) { 
        printf("%c ", buffer[i]);
    }
    }

    printf("\n");

    for (int i = 0; i < size2read; i++) {
        printf("%02X ", (BYTE)buffer[i]);
    }    

    printf("\n");

    }
}
    
}
}

typedef struct _VECTXCPT_CALLOUT_ENTRY {
    LIST_ENTRY Links;                        // Doubly linked list: Flink & Blink
    PVOID reserved[2];                       
    PVECTORED_EXCEPTION_HANDLER VectoredHandler;
} VECTXCPT_CALLOUT_ENTRY, *PVECTXCPT_CALLOUT_ENTRY;

// Shout out to rad98 - https://github.com/rad9800/misc/blob/main/bypasses/ClearVeh.c
BOOL getVehTable(HANDLE hProcess, int size2read) {

printf("base: %p\n", ntdllBase);

//reading dos header
IMAGE_DOS_HEADER dh;
if (!ReadProcessMemory(hProcess, ntdllBase, &dh, sizeof(IMAGE_DOS_HEADER), NULL)) {
    printf("error reading memory of process ID\n");
   return FALSE;
}

//checks for a valid PE file
if (dh.e_magic != IMAGE_DOS_SIGNATURE) {
    printf("error 3 %lu\n", mygetlasterror());
    return FALSE;
} else {
    printf("\x1b[92m[+]\x1b[0m Valid PE file: YES-%x\n", dh.e_magic);
}

//getting nt headers
IMAGE_NT_HEADERS nt;
if (!ReadProcessMemory(hProcess, (BYTE*)ntdllBase + dh.e_lfanew, &nt, sizeof(IMAGE_NT_HEADERS), NULL)) {
    printf("error reading NT headers from remote process\n");
    return FALSE;
}

//getting offset and starting a for loop to get all sections
DWORD sectionOffset = dh.e_lfanew + sizeof(IMAGE_NT_HEADERS);
IMAGE_SECTION_HEADER section;

//looping through
for (int i=0; i < nt.FileHeader.NumberOfSections; i++) {

    
if (!ReadProcessMemory(hProcess, (BYTE*)ntdllBase + sectionOffset + (i * sizeof(IMAGE_SECTION_HEADER)), &section, sizeof(IMAGE_SECTION_HEADER), NULL)) {
    printf("Error reading section memory %lu", mygetlasterror());
    }

    if (mystrcmp(section.Name, ".data") == 0) {
    printf("\x1b[92m[+]\x1b[0m %s\n", (char*)section.Name);

    BYTE* address = (BYTE*)ntdllBase + section.VirtualAddress;
    printf("\x1b[92m[+]\x1b[0m Section: %s | Address: 0x%p | Size: %d\n", section.Name, (void*)address, section.SizeOfRawData);


    LIST_ENTRY buffer;
    if (!ReadProcessMemory(hProcess, (BYTE*)ntdllBase + section.VirtualAddress, &buffer, sizeof(buffer), NULL)) {
        printf("Error reading data %lu\n", mygetlasterror());
    }

    // Common list walk
    LIST_ENTRY next = buffer;
    

    while (next.Flink != 0) {
        VECTXCPT_CALLOUT_ENTRY entry;
        if (!ReadProcessMemory(hProcess, next.Flink, &entry, sizeof(VECTXCPT_CALLOUT_ENTRY), NULL)) {
            printf("END\n");
            break;
        }

        printf("Encoded Handler: %p\n", entry.VectoredHandler);
        printf("Decoded Handler: %p\n", DecodePointer(entry.VectoredHandler));

        
         if (!ReadProcessMemory(hProcess, next.Flink, &next, sizeof(next), NULL)) {
            break;
        }
    }

    }
    
}

return 0;
}

int writeMem(HANDLE hProcess, void* address, BYTE* data, int size) {
    if (!WriteProcessMemory(hProcess, address, data, size, NULL)) {
        printf("Error writing to process memory at 0x%p: Error %lu\n", address, mygetlasterror());
    }
    return 0;
}

void* addressMath(void* address1, int num) {

    void* retAddress = (BYTE*)address1 - num;

    return retAddress;

    return 0;
}

// void* convertEndian(unsigned char* bytes) {
//     unsigned char out[12];
//     printf("0x");
//     for (int i=12; i >= 0; i--) {
//         if (bytes[i] == 0x20) continue;
//         out[i] = bytes[i];
//
//         printf("%c", out[i], i);
//     }
//     printf("\n");
//     return 0;
// }

int Save() {
    
    FILE* file = fopen("out.slp", "wb");

    for (int i=0; i < countImport; i++) {
    fwrite(&imports[i], sizeof(Imports), 1, file);          // Write Imports to file
    }

    int nextOffset = countImport * sizeof(Imports);         // I need to write filler

    for (int i=0; i < countModules; i++) {
        fwrite(&modules[i], sizeof(Dlls), 1, file);         // Write Modules to file
    }

    if (funcCount == 0) return 0;

    writeCon("Writing available functions\n");

    for (int i=0; i < funcCount; i++) {
        fwrite(&functions[i], sizeof(function), 1, file);
    }
    
}

BOOL staticDisasm(char* buff, char* intbuff) {

    typedef int(__stdcall* pDisasm)(int argc, char* argv[]);

    void* hMod = LoadLibraryA("staticDisasm.dll");

    if (!hMod) {
        printf("Place staticDisasm.dll into the current directory\n");
        return TRUE;
    }

    pDisasm Disasm = (pDisasm)GetProcAddress(hMod, "staticDisasm");

    if (!Disasm) return 0;

    char* args[3];
    
    args[0] = "staticDisasm";
    args[1] = buff;
    args[2] = intbuff;

    Disasm(3, args);
}

int alrInj = 0; // Dont want to reload dll
typedef int(__stdcall* pbridge)(HANDLE, char*, DWORD);
pbridge bridge;
// This does Injection
// Make this use code cave
BOOL injectBridge(HANDLE hProcess, char* path) {

if (alrInj == 0) {
void* hMod = LoadLibrary("bridge.dll");
if (!hMod) {
    writeCon("Make sure bridge.dll is in the working directory...\n");
    return 1;
}

bridge = (pbridge)GetProcAddress(hMod, "bridge");
if (!bridge) return 0;

alrInj = 1;
}

if (!bridge(hProcess, path, threadid)) {   // This is using the primary thread no matter what
    return 1;
}

printf("[!]bridge setup\n");
return 0;
}

int loadCmdPack(char* option, int getHistory, int startUp) {
    if (cmdMod == NULL && startUp == 1) {
    cmdMod = LoadLibrary("cmdPack.dll");
    if (!cmdMod) {
        //writeCon("Place cmdPack.dll into working directory...\n");
        return 2;
    }
    cmd = (cmdPack)GetProcAddress(cmdMod, "cmdPack");
    writeCon("cmdPack.dll loaded - Additional commands listed Below\n!noob - Tutorial\n!history - cmd history\n");
    //fillPack("cmdPack", 0, cmdMod);
    }

    if (startUp !=2) {
    cmd(option, getHistory, startUp);
    }
    return 1;
}

int assembler(unsigned char* buff, int size) {
    typedef void*(__stdcall *assemble)(unsigned char*, int, char*);
    void* hMod = LoadLibraryA("avengers.dll");
    if (!hMod) {
        writeCon("Make sure avengers.dll is in current directory...\n");
        return 0;
    }

    assemble asm = (assemble*)GetProcAddress(hMod, "assembler");
    asm(buff, size,  "-bytes");
    FreeLibrary(hMod);
    return 0;
}

int cmdPacksStartup = 0;
int Editor(void* hProcess) {

    void* hMod = LoadLibrary("Edit.dll");
    if (!hMod) return 0;

    typedef int(__stdcall *Editor)(void);

    Editor edit = (Editor)GetProcAddress(hMod, "Editor");
    if (!edit) return 0;

    printf("Editor Usage:\n[*]Ctrl+P is local load\n[*]Ctrl+I to Inject into debugee\n[*]Exit to Abort\n");
    FreeLibrary(cmdMod);
    int res = 0;
    
    res = edit();

    // Local ctrl+p
    if (res == 1) {
        printf("Hot swapping dlls\n");
        void* newMod = LoadLibrary("cmdPackEdit.dll"); // New dll
        if (!newMod) printf("Error Loading cmdPackEdit\n");
        cmd = GetProcAddress(newMod, "cmdPack");    // new func same name
        if (!cmd) printf("Error getting cmdPack export\n");
        cmdPacksStartup = 1;
        cmdMod = newMod;
        return 0;
    }

    // Inject crtl+i
    if (res == 2) {
        void* newMod = LoadLibrary("cmdPack.dll");  // Local dll stays the same
        if (newMod) {
        cmd = GetProcAddress(newMod, "cmdPack");    // Set cmd pack as OG
        }

        HANDLE hFile = CreateFileA("cmdPackEdit.dll", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (!hFile) {
           printf("Please place cmdPackEdit.dll into working directory...\n");
           return 0;
        }
        char path[128];
        GetFinalPathNameByHandleA(hFile, path, sizeof(path), 0);
        printf("%s %lu\n", path, strlen(path));
        injectBridge(hProcess, path);
        CloseHandle(hFile);
        return 0;
    }

    if (res == 3) {
    
    FILE* f = fopen("cmdPackEdit.c", "rb");
    if (!f) {
        printf("cmdPackEdit.c does not exist\n");
        return 3;
    }

    fseek(f, 0, SEEK_END);
    int size = ftell(f);
    fseek(f, 0, SEEK_SET);

    unsigned char* buff = malloc(size);
    fread(buff, size, 1, f);
        
    assembler(buff, size); // file extention doesnt matter

    free(buff);
    }

    void* newMod = LoadLibrary("cmdPack.dll");  // Local dll stays the same
    if (newMod) {
    cmd = GetProcAddress(newMod, "cmdPack");    // Set cmd pack as OG
    }

    return 0;

}

int byte2char(unsigned char byte, unsigned char* outbuff) {
    
    unsigned char buff = (byte >> 4) & 0xF;
    unsigned char buff2 = byte & 0xF;

    if (buff < 10) {
        buff = '0' + buff;
    } else {
        buff = buff + ('A' - 10);
    }

    if (buff2 < 10) {
        buff2 = '0' + buff2;
    } else {
        buff2 = buff2 + ('A' - 10);
    }

    outbuff[0] = buff;
    outbuff[1] = buff2;
    outbuff[2] = 0x20;  

    return 0;
}

unsigned long long charToAddress(char* buff) {

    int spaceCount = 0;
    unsigned long long addr = 0;
    for (int i=0; i < 23; i+=2) {

        if (buff[i] == 0x20) {
            i--;
            spaceCount++;
            continue;
        }

        if (buff[i] >= '0' && buff[i] <= '9') {
            buff[i] = buff[i] - '0';
        } else if (buff[i] >= 'A' && buff[i] <= 'F') {
            buff[i] = buff[i] - 'A' + 10;
        } else {
            buff[i] = buff[i] - 'a' + 10;
        }

        if (buff[i+1] >= '0' && buff[i+1] <= '9') {
            buff[i+1] = buff[i+1] - '0';
        } else if (buff[i+1] >= 'A' && buff[i+1] <= 'F') {
            buff[i+1] = buff[i+1] - 'A' + 10;
        } else {
            buff[i+1] = buff[i+1] - 'a' + 10;
        }

        unsigned char byte = (buff[i] << 4 | buff[i+1]);
        addr = (addr << 8) | byte;

    }

    if (spaceCount != 7) return 0;

    return addr;
}

// gui patcher
int Patcher(void* hProcess, void* address, int size) {

    void* hMod = LoadLibrary("Edit.dll");
    if (!hMod) {
        printf("Place Edit.dll and cmdPackEdit.c into the current directory\n");
        return 2;
    }

    typedef int(__stdcall *Editor)(void);

    Editor edit = (Editor)GetProcAddress(hMod, "Editor");
    if (!edit) return 0;

    FILE* f = fopen("cmdPackEdit.c", "wb");
    if (!f) return 3;

    unsigned char* buff = malloc(size);

    if (!ReadProcessMemory(hProcess, address, buff, size, 0)) return 4;

    for (int j=0; j < size; j++) {
    unsigned char tmp[3];
    byte2char(buff[j], &tmp);
    int wres = fwrite(tmp, 1, sizeof(tmp), f);
    if (wres == 0) return 5;
    }

    fclose(f);
    
    int res = 0;
    res = edit();
    if (!res) return 0;

    FILE* o = fopen("cmdPackEdit.c", "rb");
    if (!o) return 3;

    fseek(o, 0, SEEK_END);
    int sizeoffile = ftell(o);
    fseek(o, 0, SEEK_SET);
    
    unsigned char* readData = malloc(sizeoffile);
    fread(readData, sizeoffile, 1, o);

    unsigned char* writeData = malloc(sizeoffile);
    int writePlace = 0;
    for (int i=0; i < sizeoffile; i+=23) {

    unsigned char tmp[25];
    int j;
    for (j = 0; j < 23; j++) {
        tmp[j] = readData[j+i];
    }

    tmp[j] = 00;

    i++; // skip 1 0x20

    unsigned long long addr = charToAddress(tmp);

    *(unsigned long long**)(writeData + writePlace) = _byteswap_uint64(addr);
    // printf("%p", *(unsigned long long**)(writeData + writePlace));
    writePlace += 8;

    }

    printf("\n");

    int writ = 0;
    if (!WriteProcessMemory(hProcess, (unsigned char*)address, writeData, writePlace, &writ)) {
        printf("Failed to write %lu bytes back... %lu\n", writ, GetLastError());
        return 6;
    }

    for (int i=0; i < writePlace; i++) {
        printf("%02X ", writeData[i]);
    }
    printf("\n");


    printf("Patched %lu bytes at [%p]\n", writ, address);

    free(writeData);
    free(buff);
    free(readData);
    return 0;
}

int procCheck(wchar_t* procName, long procId) {
    long id = GetProc(procName, 0);
    if (id == procId) return 0;
    return 1;
}

typedef struct {
    uint64_t addr;
    int rva;
    int type;
    uint64_t resolved;

} redirection;

redirection* direction;

int addrTracker = 0; // tracking number of redirection structs for main loop also
int tracker = 0;

int findJmp(void* hProcess, unsigned char* codeStart, int Size) {

    unsigned char* buff = malloc(Size);
    void* sizeToRead = Size;
    ReadProcessMemory(hProcess, codeStart, buff, Size, 0);

    for (int i=0; i < Size; i++) {
        if (buff[i] != 0xE8) continue;
        if (buff[i+6] == 0x48 || buff[i+5] == 0x48) {
        tracker++;
        }
    }

    direction = malloc(tracker * sizeof(redirection));

    for (int p=0; p < tracker; p++) {
        direction[p].addr = 0;
        direction[p].resolved = 0;
        direction[p].rva = 0;
        direction[p].type = 0;
    }
    
    for (int i=0; i < Size; i++) {
        if (addrTracker >= tracker) break;
        if (buff[i] != 0xE8 && buff[i] != 0xE9) continue;
        if (buff[i+6] == 0x48 || buff[i+5] == 0x48) {
        } else continue;

        direction[addrTracker].addr = (void*)(codeStart + i);
        direction[addrTracker].rva = i;
        if (buff[i] == 0xE8) direction[addrTracker].type = 1;
        if (buff[i] == 0xE9) direction[addrTracker].type = 2;

        int32_t disp = 0;
        int negDisp = 0;
        for (int s=0; s < 4; s++) {
            disp |= buff[i+s+1] << s*8; // shift disp into place
        }

        // Check for last byte 00 or 0xFF and skip if not
        if (buff[i+4] != 0x00 && buff[i+4] != 0xFF) {
            tracker--;
            continue;
        }

        uint64_t nextRip = (uint64_t)(codeStart + i) + 5; 

        //if (direction[addrTracker].resolved >= codeRegions->codeBounds[0].start && direction[addrTracker].resolved <= codeRegions->codeBounds[0].end) {
        direction[addrTracker].resolved = (uint64_t)(nextRip + disp);
        //}

        addrTracker++;

        if (addrTracker == tracker) break;

    }

    return 0;
}

int stackWalk(void* hProcess, unsigned char* rsp) {

    char buff[0x1000];
    ReadProcessMemory(hProcess, rsp, &buff, sizeof(buff), NULL);

    for (int i=0; i < sizeof(buff); i+=8) {
        if ((*(void**)((unsigned char*)buff + i)) == 00) continue;
        int sectionFound = 0;
        for (int j=0; j < 10; j++) {
        if ((*(void**)((unsigned char*)buff + i)) <= codeRegions->codeBounds[j].end && (*(void**)((unsigned char*)buff + i)) >= codeRegions->codeBounds[j].start) {
            printf("[%lu] 0x%p - Section: %s\n", i, *(void**)((unsigned char*)buff + i), codeRegions->codeBounds[j].name);
            if (mystrcmp(codeRegions->codeBounds[j].name, ".text") == 0 && aggresive == 1) {
                readRawAddr(hProcess, *(void**)((unsigned char*)buff + i), 25, 0, 0);
            }
            sectionFound ^= 1;
            break;
        } 
        }
        if (sectionFound == 0) {
            printf("[%lu] 0x%p\n", i, *(void**)((unsigned char*)buff + i));  
        
        // GUI TRACKER
        if (isAPI == 1) {
        unsigned char stackGuiBuff[32];
        snprintf(&stackGuiBuff, 32, "[%lu]\t0x%p\r\n", i, *(void**)((unsigned char*)buff + i));
        sendOutputToGui(stackGuiBuff);
        }
        //
        }
    }

    if (aggresive == 1) {
    for (int i=0; i < sizeof(buff); i++) {
        printf("%02X ", ((unsigned char*)buff)[i]);
    }
    printf("\n");
    } else {
        writeCon("Use !grr command to dump raw stack\n");
    }

    return 0;
}

typedef struct {
    uint64_t addr;
    char nameOfSection[32];
} POINTERS;
POINTERS* point;

int getDataPointers(void* hProcess, unsigned char* data, int Size) {
    
    point = malloc((Size) * sizeof(POINTERS));
    unsigned char* buff = malloc(Size); 
    ReadProcessMemory(hProcess, data, buff, Size, 0);

    int pointcount = 0;
    for (int i=0; i < Size; i+=8) {
        if ((*(void**)((unsigned char*)buff + i)) == 00) continue;
        for (int j=0; j < 10; j++) {
        if ((*(void**)((unsigned char*)buff + i)) <= codeRegions->codeBounds[j].end && (*(void**)((unsigned char*)buff + i)) >= codeRegions->codeBounds[j].start) {
            point[pointcount].addr = *(void**)((unsigned char*)buff + i);
            strcpy(point[pointcount++].nameOfSection, codeRegions->codeBounds[j].name);
            break;
        } 
        }

    }
    return 0;
}

typedef struct {
    void* address;
    unsigned char type;
} SusRegions;

SusRegions* sus; 

void* findPacked(void* hProcess, unsigned char* code, int size) {

    sus = malloc(500 * sizeof(SusRegions));

    for (int i=0; i < 500; i++) {
        sus[i].address = 0;
        sus[i].type = 0x00;
    }

    unsigned char* buffer = malloc(size);

    if (!ReadProcessMemory(hProcess, (void*)code, buffer, size, 0)) {
        printf("Error Reading Memory...\n");
        return 0;
    }

    int numberOfsus = 0;
    int howFarIn = 0;
    for (int i=0; i < size; i++) {

    __m512i zmm = _mm512_load_si512(buffer+i);
    __m512i zmm2 = _mm512_load_si512(buffer+i+64); // Nice double pump

    // uint8_t out[128];
    // _mm512_store_si512((__m512i*)out, zmm);
    // _mm512_store_si512((__m512i*)out+64, zmm2); // storing zmm

    __m512i bytecmp = _mm512_set1_epi8(0x48);

    __mmask64  res = _mm512_cmpeq_epi8_mask(zmm, bytecmp);
    __mmask64  res2 = _mm512_cmpeq_epi8_mask(zmm2, bytecmp);
    i+=128;
    if (res2 || res) continue;


    if (buffer[i] != 0x48) {
    
        for (int j=0; j < 500; j++) {

                if (code + i + 500 > code + size) {
                    free(buffer);
                    if (numberOfsus > 0) return 1;
                    return 0;
                }

                if (buffer[i+j] == 0x48 || buffer[i+j] == 0xE8 || buffer[i+j] == 0xE9 || buffer[i+j] == 0xC3 || buffer[i+j] == 0x0F && buffer[i+j+1] == 0x38) {
                    break;
                }

                if (j == 499) {
                i+=j;
                //printf("Found at 0x%p", code + i + j);
                sus[numberOfsus++].address = code + i + j;
                }
            }
        }

    }

    free(buffer);
    if (numberOfsus > 0) {
        return 1;
    }

    return 0;
}

typedef struct {
    const char* name;
    char help[128];
} CommandName;

static const CommandName COMMANDS[] = {{"reg", "[!] List startup registers"}, {"getreg", "[!] Get current register values"}, {"bp", "[!] Set a breakpoint"}, {"write", "[!] Write to an address"}, {"threads", "[!] List threads"}, {"swap", "[!] Swap thread (Run !threads to get #)"}, {"dump", "[!] Dump an address"}, {"disasm", "dissassemble functions"}, {"rebuild", "build a PE from memory"}, {"sub", "Dump before an address"}, {"func", "get function count and exception info"}, {"jmp", NULL}, {"sw", NULL}, {"pointers", NULL}, {"hot", NULL}, {"mbi", NULL}, {"bit", NULL}, {"var", NULL}, {"veh", NULL}, {"imports", NULL}, {"entry", NULL}, {"dllcheck", NULL}, {"dllexp", NULL}, {"wor", NULL}, {"hooked", NULL}, {"heap", NULL}, {"static", NULL}, {"rsrc", NULL}, {"net", NULL}, {"mz", NULL}, {"rx", NULL}, {"stubs", NULL}, {"proc", NULL}, {"cpu", NULL}, {"attr", NULL}, {"peb", NULL}, {"params", NULL}, {"gsi", NULL}, {"cfg", NULL}, {"sig", NULL}, {"pwr", NULL}, {"handles", NULL}, {"handlesEx", NULL}, {"vendor", NULL}, {"dll", NULL}, {"tcp", NULL}, {"clear", NULL}, {"exit", NULL}, {"kill", NULL}, {"help", NULL}, {"ext", NULL}, {"wsl", NULL}, {"cmd", NULL}, {"edit", NULL}, {"docs", NULL}, {"save", NULL}, {"packs", NULL}, {"unload", NULL}, {"start", NULL}, {"pebPatch"}};

int getHelp(char* buff) {
    for (int i=0; i < 60; i++) {
        if (mystrcmp(COMMANDS[i].name, buff + 1) == 0) {
            if (COMMANDS[i].help[0] == 00) {
                printf("[!] Help entry not yet filled out\n");
                return 0;
            }
            printf("%s\n", COMMANDS[i].help);
        }

    }
}

int checkMatch(char* buff) {
    int len = mystrlen(buff);
    int listed = 0;

    for (int j=0; j < 60; j++) {
        
        int score = 0;
        for (int p=0; p < mystrlen(COMMANDS[j].name);p++) {

        if (COMMANDS[j].name[p] == 00) break;

        for (int i=0; i < len; i++) {
            if (buff[i] == 00) break;
            if (COMMANDS[j].name[p] != buff[i]) continue;
            score++;
            
            if (score >= 3) {
                listed++;
                printf("Did you mean?:\n[!]!%s\n", COMMANDS[j].name);
                getHelp(buff);
                if (listed > 3) return 1;
            }

        }
        } 
        }
    return 1;
}

int slpWalk(char* filePath) {
   
    FILE* f = fopen(filePath, "rb");
    if (!f) return 1;

    fseek(f, 0, SEEK_END);
    int size = ftell(f);
    fseek(f, 0, SEEK_SET);

    unsigned char* slp = malloc(size);
    fread(slp, 1, size, f);

    int DIFF = 0;

    writeCon("BENDING SPACE AND TIME TO OUR WILL");
    for (int p=0; p < 3; p++) {
        writeCon(".");
        Sleep(100);
    }
    writeCon("\n");

    int importCount = 0;
    for (int p=0; p < countImport; p++) {
    Imports* Inimport = slp + (p * sizeof(Imports));
    if (Inimport->name[0] == 'C' && Inimport->name[1] == NULL ) break;
    if (mystrcmp(Inimport->name, imports[p].name) == 0) continue;
    printf("Diff found: %s %s\t [0x%p]\n", imports[p].name, Inimport->name, imports[p].address);
    DIFF++;
    }
    
    int ModuleOffset = countImport * sizeof(Imports);
    int j = 0;
    for (int p=0; p < countModules; p++) {
        Dlls* module = slp + ModuleOffset + j * sizeof(Dlls);
        if (module->modName[0] != 'C') break;
        j++;
        //wprintf(L"%ws\n", module->modName);
        if (strcmp(module->modName, modules[p].modName) == 0) continue;
        wprintf(L"Diff found: %ws\n", module->modName);
        DIFF++;
    }

    int funcTracker = 0;
    for (int s=0; s < 500; s++) {       // Increase 

        function* func = slp + ModuleOffset + j * sizeof(Dlls) + s * sizeof(function);

        if (functions[funcTracker].op[0].asm[0] == 00) break;   // stop if user hasnt disasm yet

        printf("%lu Begin: %p\t End: %p\tType: %02X\n", s, functions[funcTracker].begin, functions[funcTracker].end, functions[funcTracker].type);
        
        for (int i=0; i < 5; i++) {
        if (!func->op[i].address) break;
        if (strcmp(func->op[i].asm, functions[funcTracker].op[i].asm) == 0) continue;
        printf("Diff found:\n%s [0x%p]\n", functions[funcTracker].op[i].asm, functions[funcTracker].op[i].address);
        DIFF++;
        }

        funcTracker++;
    }

    if (DIFF == 0) {
        printf("Its the same...\n");
    }

    return 0;
}
wchar_t* secondParam = NULL; // argv[2]
wchar_t* dllChoice; // Only for DLLs

int dumped = 0;
int DumpReg(char* name, int isIn) {
    HKEY out;
    long res = RegOpenKeyExA(HKEY_LOCAL_MACHINE, name, 0, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_READ, &out);

    printf("[!] %s\n", name);

    //if (endWalk() == 1) return 0;

    if (!out) return 0;
                
    for (int p=0; p < 10; p++) {
    
    char buff[255]; 
    res = RegEnumKeyA(out, p, &buff, sizeof(buff));
    
    if (buff[0] != 00) {
    printf("%s\n", buff);
    }

    char in[255];
    sprintf(in, "%s\\%s", name, buff);
 
    if (res == ERROR_NO_MORE_ITEMS || res == ERROR_MORE_DATA || res == ERROR_ACCESS_DENIED) return 0;


    // do it again
    DumpReg(in, 1);
    }
        
    return 0;
}

typedef struct EPROCESSINFO {
    unsigned long long addr;
    unsigned long offset;
} EPROCESSINFO;
            
EPROCESSINFO info;

#define IOCTL_GET_EPROC_OFFSET CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
int getEprocOffset() {
    
    HANDLE h = CreateFileW(L"\\\\.\\Glyph", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);

    if (h == INVALID_HANDLE_VALUE) {
        printf("Failed to open driver %u\n", mygetlasterror());
        return 1;
    }

    int ret = 0;
    DeviceIoControl(h, IOCTL_GET_EPROC_OFFSET, 0, 0, &info, sizeof(EPROCESSINFO), &ret, 0);

    printf("EPROCESS: Offset: %02X [0x%p]\n", info.offset, info.addr);
    return 0;
}

typedef struct GRID {
    uint64_t address;
    char name[128];
} GRID;

GRID* grid(char* fileBuff, int sizeOfFile) {

    int upUntil = 0;
    int done = 0;
    int Total = 0;
    
    printf("Setting up the grid...\n");

    GRID* griddy = malloc(15 * sizeof(GRID));
    if (!griddy) return 0;

    for (int i=0; i < 10; i++) {
        strcpy(griddy[i].name, "NULL");
        griddy[i].address = 00;
    }
    
    for (int i=0; i < 10; i++) {
        
        if (upUntil+1 == 0x00) break;

        char line[150];
        // get each line
        int j;
        for (j=0; ; j++) {
            line[j] = fileBuff[j+upUntil];
            if (line[j] == 0x0A || line[j] == 0x0D || line[j] == 00) {
                line[j] = 00;
                break;
            }

        }

        upUntil += j+2;

        strcpy(griddy[i].name, &line);

    }

    return griddy;
}

typedef struct lastDisasm {
    int lastFuncDisasm;
    int size;
} lastDisasm;
lastDisasm lastFunction; // one struct allocation, no malloc

char *breakBuff;
int breakSet = 0;

int BREAKENTRY(wchar_t* path) {
    void* hMod = LoadLibrary("fiberEntryWrite.dll");
    if (!hMod) return 0;
    typedef int (__stdcall* pbreakin)(wchar_t*);
    pbreakin breakin = GetProcAddress(hMod, "BreakEntry");
    int procID = breakin(path);
    return procID;
}

DWORD WINAPI hotKeys(void* param) { 

// quality of life
SYSTEM_POWER_STATUS pw;
GetSystemPowerStatus(&pw);
if (pw.BatteryLifePercent < 10 && pw.ACLineStatus != 1) {
    printf("Umm... you may want to plug in your pc your at %lu\n", pw.BatteryLifePercent);
}
//

RegisterHotKey(NULL, 1, MOD_CONTROL | MOD_ALT, 'E');

MSG msg;
while (GetMessage(&msg, NULL, 0, 0)) {
    if (msg.message == WM_HOTKEY) {
        if (msg.wParam == 1) {
            Editor(param);
        }
    }
}

return 0;
}

int checkLnk(wchar_t* path) {

    FILE* f = _wfopen(path, L"rb");
    if (!f) return 0;

    fseek(f, 0, SEEK_END);
    int size = ftell(f);
    fseek(f, 0, SEEK_SET);  
    unsigned char* mem = malloc(size);
    fread(mem, size, 1, f); 

    printf(".lnk Flags: %lu\n", *(DWORD*)(mem + 0x14));
    WORD idListSize = *(WORD*)(mem + 0x4C);    
    unsigned char* start = (mem + 0x4C + 2);

    WORD nextListSize = *(WORD*)(start + idListSize);    
    unsigned char* nextStart = (unsigned char*)((start + idListSize + 2) + nextListSize);

    WORD nameLen = *(WORD*)(nextStart);

    // int i;
    // for (i=0; ; i+=2) {
    //     if (nextStart[i] == 0x2D) break;
    //     printf("%c", nextStart[i]);
    // }
    // printf("\n");

    wprintf(L"%ws\n", nextStart);

    return 0;
}

void* getModuleFunctionBoundaries(void* hProcess, int getBound, uint64_t* funAddress) {
                                               
    void* ki = 0;
    for (int i=0; i < countModules; i++) {
        for (int j=0; j < modules[i].exportCount; j++) {     
            if (mystrcmp("KiUserInvertedFunctionTable", modules[i].export[j].name) == 0) {
                ki = modules[i].export[j].address;
                break;
            }
        }
        if (ki != 0) break;
    }

    if (ki == 00) return 0;


    unsigned char tableBuff[1028];
    if (!ReadProcessMemory(hProcess, ki, &tableBuff, sizeof(tableBuff), 0)) {
        return 1;
    }

    int lastQuit = 0;
    int modTrack = 2;
    void* baseAddress = 0;
    for (int i=1; ; i++) {

    if (i == 2) {   // This gets the base address bc base is entry #2
    baseAddress = *(void**)((unsigned char*)ki + (0x18 * i));
    }

    int isGood = 0;
    for (int j=0; j < countModules; j++) {
        if (modules[j].modAddress == *(void**)((unsigned char*)ki + (0x18 * i))) {
        wprintf(L"About to dump %ws [0x%p]...\n", modules[j].modName, modules[j].modAddress);
        if (getBound == 1 && !funAddress) { getchar(); }
        isGood = 1;
        }
    }

    void* module = *(void**)((unsigned char*)ki + (0x18 * i));

    if (module == 0x00) break;  // Ending
    if (!isGood) continue;
    
    printf("Module Base: 0x%p\n", module);
    printf("+++++++++++++++++\n");

    if (getBound != 1) continue;    // stop here if dont want function boundaries

    _IMAGE_RUNTIME_FUNCTION_ENTRY* entry = *(void**)((unsigned char*)ki + ((0x18 * i) - 8));

    for (int j=0; ; j++) {

        if ((unsigned char*)module + entry[j].BeginAddress == (unsigned char*)module + entry[j].EndAddress) break;

        if (funAddress == 0) {
        printf("0x%p - 0x%p\tRVA: %p\n", (unsigned char*)module + entry[j].BeginAddress, (unsigned char*)module + entry[j].EndAddress, entry[j].BeginAddress);
        readRawAddr(hProcess, (unsigned char*)module + entry[j].BeginAddress, 999, 0, 0);
        }

        if (funAddress != 0) {
        if (((unsigned char*)module + entry[j].BeginAddress) == funAddress) {
            printf("0x%p - 0x%p\tRVA: %p\n", (unsigned char*)module + entry[j].BeginAddress, (unsigned char*)module + entry[j].EndAddress, entry[j].BeginAddress);
            readRawAddr(hProcess, (unsigned char*)module + entry[j].BeginAddress, 999, 0, 0);
            if (endWalk() == 1) return 0;
        }
        continue;
        }
        
        if (endWalk() == 1) {
            if (lastQuit == 1) return 0;
            lastQuit = 1;
            break;
        }

        lastQuit = 0; 

    }

    }

    return baseAddress;
}

int debugModRM(unsigned char modRM, int* outType, int* outReg) {
    //printf("MODRM: %02X - %02X - %02X\n", modRM >> 6, (modRM >> 3) & 7, modRM & 7);
    *outType = modRM >> 6;
    *outReg = modRM & 7;
    return 0;
}

unsigned char* buffer;
int alrset = 0;

int findLea(void* hProcess, unsigned char* address, int size, int loud, unsigned char* findAddress) {

    int leaCount = 0;
    int realCount = 0;

    if (!alrset) {
    alrset = 1;
    buffer = malloc(size);
    ReadProcessMemory(hProcess, address, buffer, size, 0);
    }
    
    for (int i=0; i < size; i++) {

        if (buffer[i] != 0x48 && buffer[i] != 0x49) continue;
        if (buffer[i+1] != 0x8D && buffer[i+1] != 0x8B) continue;

        unsigned int ripRel = (buffer[i+3]) << 0 | (buffer[i+4]) << 8 | (buffer[i+5]) << 16 | (buffer[i+6]) << 24;
        unsigned int currentRip = i+7;

        unsigned long long res = (unsigned long long)((unsigned char*)address + currentRip + ripRel);

        // only for findddress
        if (findAddress != 0) {
            int type = 0;
            int reg = 0;
            debugModRM(buffer[i+2], &type, &reg);
            if (type != 0 || reg != 5) continue;

            if (aggresive == 1) {
            printf("%lu base: %p rip+address: %p disp: %p final: %p\n", realCount++, address + i, address + currentRip, ripRel, res);
            }

            if (res == findAddress) {
            printf("found a dref at %p: %p\n", address + i, res);
            }
            continue;
        }

        if (res <= codeRegions->codeBounds[0].end && res >= codeRegions->codeBounds[0].start) {
        
        unsigned char tmp[50];
        if (!ReadProcessMemory(hProcess, res, &tmp, sizeof(tmp), 0)) {
            continue;
        }

        leaCount++;

        realCount++;

        if (loud != 0) {
        printf("current rip + rel32: 0x%p\n", (currentRip + ripRel));
        printf("(%lu) [lea] found at 0x%p\n", realCount, address + (currentRip + ripRel));

        for (int i=0; i < countImport; i++) {
            if (imports[i].address == (void*)(address + (currentRip + ripRel))) {
                printf("[!] IMPORT: %s\n", imports[i].name);
                getchar();
            }
        }

        if (tmp[0] == 'M' && tmp[0] == 'Z') {
            printf("Loading a dll... check this\n");
            getchar();
        }

        for (int j=0; j < 50; j++) {
            printf("%02X ", tmp[j]);
        }
        printf("\n");
        
        }
    
    }

    }

    if (loud == 0 && findAddress == 0) {
        printf("Number of lea instructions: %lu\n", realCount);
        getchar();
        findLea(hProcess, address, size, 1, 0);
    }

    //free(buffer);
    return 0;
}

typedef struct diffOut {
    UINT64 address;
    char name[128];
} diffOut;

int diffDiskNtdll(void* hProcess, void* ntdllBase) {

    void* hDiff = LoadLibraryA("compareSyscalls.dll");
    if (!hDiff) {
        writeCon("Place compareSyscalls.dll into the working directory\n");
        return 1;
    }

    typedef diffOut* (__stdcall* pdiffNtdll)(void*, void*);

    pdiffNtdll get = (pdiffNtdll)GetProcAddress(GetModuleHandle("compareSyscalls.dll"), "diffNtdll");
    
    diffOut* in = get(hProcess, ntdllBase);
    if (!in) return 1;

    for (int i=0; i < 64; i++) {
        if (!in[i].address) break;
        printf("diff: %s [0x%p]\n", in[i].name, in[i].address);
    }

    FreeLibrary(hDiff);
    return 0;
}

typedef struct {
    void* address;
} sexportAddr;

typedef struct {
    char name[128];
    int timesCalled;
    int currentAddressCount;
    sexportAddr addr[300];
} sexportData;

__declspec(dllexport) sexportData exportData[1000]; // may need to adjust I want all called exports

int cmdCheckForImportString(void* hProcess, char* buff, HASHMAP* map) {

    // tmp fix bc hashmap is acting up on new 5000 import cap 
    ENTRY res = {0};

    for (int i=0; i < countImport; i++) {
        if (strcmp(imports[i].name, buff) == 0) {
            strcpy(res.key, imports[i].name);
            res.address = imports[i].address;
        }
    }

    if (res.address != 0) {
    
    readRawAddr(hProcess, res.address, 999, 0, 0);

    for (int j=0; ; j++) {
        if (remoteDLLInfo[j].address == 0x00) break;
        if (remoteDLLInfo[j].textStart <= res.address && remoteDLLInfo[j].textEnd >= res.address) {
            printf("\nIMPORT: %s\t0x%p\n", res.key, res.address);
            printf("[!] RVA: %p\t", (unsigned long)((unsigned char*)res.address - remoteDLLInfo[j].textStart));
            wprintf(L"[%ws]\n", remoteDLLInfo[j].dllName);

            // int isgood = 0;
            // for (int d=0; d < countModules; d++) {
            // for (int p=0; p < modules[d].exportCount; p++) {
            // if (mystrcmp(modules[d].export[p].name, buff) == 0) {
            //     if (modules[d].export[p].timesCalled != 0) {
            //     printf("Times called: %lu\n", modules[d].export[p].timesCalled);
            //     }
            // }
            // }
            // }

            for (int d=0; ; d++) {
                if (exportData[d].timesCalled == 0 || d >= 1000) break;
                if (strstr(exportData[d].name, buff) != 0) {
                printf("Times called: %lu\n", exportData[d].timesCalled);

                for (int a=0; ;a++) {
                    if (exportData[d].addr[a].address == 00) break;
                    printf("0x%p\n", exportData[d].addr[a].address);
                }
                
                break;
                }
            }

            
            return 1;
        }
    }

    }

    return 0;
}

// scan for peb references in .text
int scanForPebRead(void* hProcess, void* start, int size) {
    
    unsigned char* checkIt = malloc(size);
    unsigned long* res = 0;
    if (!ReadProcessMemory(hProcess, (void*)start, checkIt, size, &res)) {
        printf("error\n");
        return 1;
    }

    printf("Walking 0x%p [%lu]\n", start, res);

    for (int i=0; i < res; i+=2) {
        if (*(unsigned short*)((unsigned char*)checkIt + i) != 0x4865) continue;
        if (*(unsigned short*)((unsigned char*)checkIt + i + 2) != 0x0C8B) continue;
        if (*(unsigned short*)((unsigned char*)checkIt + i + 4) != 0x6025) continue;
        printf("peb resolved at 0x%p\n", (unsigned char*)start + i);
    }

    printf("clean\n");
    return 0;
}

// dll math
int checkForRva(char* buff) {
    if (buff[0] == 0) return 1;
    for (int i=0; i < mystrlen(buff); i++) {
        if (buff[i] != 'd' && buff[i] != 'D') continue;
        if (buff[i+1] != 'l' && buff[i+1] != 'L') continue;
        if (buff[i+2] != 'l' && buff[i+2] != 'L') continue;
        if (buff[i+3] != '+') continue;
        if (buff[i+4] == 00) {
            printf("send RVA in 0x?? form");
            return 1;
        }

        char string[128];
        int j;
        for (j=0; j < i + 3; j++) {
            string[j] = buff[j];
        }

        string[j] = 00;

        ENTRY* out = read(dllMap, string);
        if (out == 0) return 1;
        printf("Dumping rva from %s\n", out->key);

        unsigned int bytes = 0;
        for (int p=0; p < 64; p+=2) {
            if (buff[i+6+p] == 00 || buff[i+6+p+1] == 00) break;

            unsigned char high = 00;
            if (buff[i+6+p] >= 'A') {
            high = ((buff[i+6+p] - 'A' + 10));
            } else {
            high = ((buff[i+6+p] - '0'));
            }

            unsigned char low = 00;
            if (buff[i+6+p+1] >= 'A') {
            low = ((buff[i+6+p+1] - 'A' + 10));
            } else {
            low = ((buff[i+6+p+1] - '0'));
            }

            unsigned char pair = (high << 4) | low;

            bytes = (bytes << 8) | pair;
        }

        readRawAddr(hProcess, out->address + (bytes) + 0x1000, 128, 0, 0);

        return 0;

    }

    return 1;
}

// find loader internal functions
int findLoadersGuts(void* hProcess, void* ntbase, int size) {

    unsigned char* ntbuff = malloc(size);
    ReadProcessMemory(hProcess, ntbase, ntbuff, size, 0);

    for (int i=0; i < size; i++) {
        if (((unsigned char*)ntbuff)[i] == 'M' && (((unsigned char*)ntbuff)[i+1] == 'Z')) {
            printf("found loader code at 0x%p\n", (unsigned char*)ntbase + i - 1);
        }

        if (((unsigned char*)ntbuff)[i] != 0x77) continue;
        if (((unsigned char*)ntbuff)[i+8] != 0x77) continue;
        if (((unsigned char*)ntbuff)[i+16] != 0x77) continue;

        unsigned char check = 0;
        check = (*(unsigned long long*)((unsigned char*)ntbuff + i - 11) >> 40);
        if (check != 0x7F) continue;

        void* newAddress = *(unsigned long long*)((unsigned char*)ntbuff + i - 11) + 0x0000000180000000;

        printf("ntdll base: 0x%p\n", newAddress);

        void* block = ((unsigned char*)ntbuff + i - 11 - 16);
        printf("size: %lu\n", *(unsigned long*)block);
        
        uint64_t* rng = (unsigned long long*)((unsigned char*)block + 0x98);

        printf("rng: %p\n", *rng);

        for (int z=0; z < 32; z+=8) {
        uint64_t* ad = (unsigned long long*)((unsigned char*)block+0x98+0x58+z);
        printf("cfg function: 0x%p\n", *ad);
        }
        break;

    }

    free(ntbuff);
    return 0;
}

// find and compute rip relative calls
int __fastcall riprelcalls(void* hProcess, void* base, int size, int show, void* search) {

    int q;
    for (q=0; ; q++) {
        if (mystrcmp(codeRegions->codeBounds[q].name, ".rdata") == 0) break;
    }

    unsigned char* relBuff = malloc(size);
    ReadProcessMemory(hProcess, base, relBuff, size, 0);

    int info[4];
    __cpuidex(&info, 7, 0);
    //printf("%02X", ((info[1] >> 16) & 1));

    int last = 0;
    for (int i=0; i < size; i++) {

        if (((info[1] >> 16) & 1) == 1) {
        __m512i zmm = _mm512_load_si512(relBuff+i);
        __m512i zmm2 = _mm512_load_si512(relBuff+i+64);
        __m512i bytecmp = _mm512_set1_epi8(0xFF);
        __mmask64  res = _mm512_cmpeq_epi8_mask(zmm, bytecmp);
        __mmask64  res2 = _mm512_cmpeq_epi8_mask(zmm2, bytecmp);
        if (!res2 && !res) {
            i+=128;
            continue;
        }
        }

        if (relBuff[i] != 0xFF) continue;
        if (relBuff[i+1] != 0x15) continue;

        DWORD rel = 0;
        uint64_t nextRip = (uint64_t)((unsigned char*)base + i) + 6;

        //printf("base: 0x%p\tnext rip: 0x%p\trip: %p\t%02X %02X %02X %02X\n", base, nextRip, i, relBuff[i+2], relBuff[i+3], relBuff[i+4], relBuff[i+5]);
        rel = (relBuff[i+5] << 24) | (relBuff[i+4] << 16) | (relBuff[i+3] << 8) | (relBuff[i+2]);

        if (search != 0) {
            
            //printf("%p - %p\n", (unsigned char*)base + rel + i + 6, search);
            if ((unsigned char*)base + rel + i + 6 == search) {
            printf("found xref: 0x%p\n", (unsigned char*)base+i);
            }
            continue;
        }
        
        unsigned long long exportAddr = 0;
        if (codeRegions->codeBounds[q].end >= (unsigned char*)base + rel + i + 6 && (unsigned char*)base + rel + i + 6 >= codeRegions->codeBounds[q].start) {
        if (!ReadProcessMemory(hProcess, (unsigned char*)base + rel + i + 6, &exportAddr, 8, 0)) {
            continue;
        }
        } else continue;

        for (int d=0; d < countModules; d++) {
            for (int z=0; z < modules[d].exportCount; z++) {
                if (exportAddr == modules[d].export[z].address) {
                    if (show) {
                    printf("%s - %lu - 0x%p [%p]\n", modules[d].export[z].name, modules[d].export[z].timesCalled, (unsigned char*)base+i, i);
                    break;
                    }

                    for (int s=0; s < 1000; s++) {
                        if (exportData[s].timesCalled == 00) {
                            exportData[s].addr[exportData[s].timesCalled].address = (unsigned char*)base+i;
                            exportData[s].timesCalled++;
                            strcpy(exportData[s].name, modules[d].export[z].name);
                            break;
                        } else if (mystrcmp(exportData[s].name, modules[d].export[z].name) == 0) {
                            if (exportData[s].timesCalled <= 299) {
                            exportData[s].addr[exportData[s].timesCalled].address = (unsigned char*)base+i;
                            exportData[s].timesCalled++;
                            }
                            break;
                        }
                    }

                    modules[d].export[z].timesCalled++;
                }
            }
        }

    }

    free(relBuff);
    return 0;
}

int normalCalls(void* hProcess, void* base, int size, unsigned char* search) {

    unsigned char* bytes = malloc(size);
    ReadProcessMemory(hProcess, base, bytes, size, 0);

    for (int i=0; i < size; i++) {
        if (bytes[i] != 0xE8) continue;

        unsigned long rel = *(unsigned long*)(bytes+i+1);

        //printf("rel found: 0x%p rel: %p\n", (unsigned char*)base+i+rel+5, rel);

        if ((unsigned char*)base+i+rel+5 == search) {
            printf("xref direct call: 0x%p [0x%p]\n", (unsigned char*)base+i, (unsigned char*)base+i+rel+5);
        }

    } 


}

// int remote() {
//     void* (*commander)() = GetProcAddress(LoadLibrary("TalkToServerDebugger.dll"), "commander");
//     if (!commander) return 1;
//     void* out = commander();
//     printf("%s\n", out);
//     return 0;
// }

int doHook = 0;
unsigned char hookfuncname[128];
// Experiemental
int hookApi(void* hProcess, char* name) {

    unsigned char jmpStub[12] = { 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
    unsigned char infiniteJump[] = { 0xEB, 0xFE };

    if (hookfuncname[0] != 00) {
        name = hookfuncname;
    }

    for (int i=0; i < countImport; i++) {
        
        if (strcmp(imports[i].name, name) == 0) {

        void* (*virt)() = GetProcAddress(GetModuleHandle("KERNEL32.DLL"), "VirtualAllocEx");
        unsigned char* mem = virt(hProcess, NULL, 2, 0x3000, 0x40);

        WriteProcessMemory(hProcess, mem, infiniteJump, 2, 0);

        *(uintptr_t*)&jmpStub[2]  = (uintptr_t)mem;

        if (WriteProcessMemory(hProcess, imports[i].address, &jmpStub, sizeof(jmpStub), 0)) {
            printf("Wrote jmp stub to [%s]\n", imports[i].name);
            printf("Press Enter...\n");
            getchar();
        }

        return 0;
        }
    }


    return 0;
}

int bgrep(void* hProcess, void* address, int size, unsigned char* bytes, int bytelen) {
    
    int pad = 16 - (size % 16);
    int incNum = 16;

    int is512 = 0;
    int info[4];

    // check cpu capatablility with avx512
    __cpuidex(&info, 7, 0);
    if ((info[1] >> 16) & 1 == 1) {
    is512 = 1;
    pad = (128 - (size % 128)) % 128;
    incNum = 128;
    }

    size += pad;

    unsigned char* in = malloc(size);
    unsigned long res = 0;
    if (!ReadProcessMemory(hProcess, address, in, size, &res)) {
        printf("Bad address 0x%p [%lu] Error: %lu\n", address, size, mygetlasterror());
        free(in);
        return 2;
    }

    __m128i key = _mm_set1_epi8(bytes[0]);

    int count = 0;
    for (int i=0; i < size; i+=incNum) {

        int mask = 0;
        if (is512 == 1) {
        __m512i zmm = _mm512_load_si512(in+i);
        __m512i zmm2 = _mm512_load_si512(in+i+64);
        __m512i bytecmp = _mm512_set1_epi8(bytes[0]);
        __mmask64  res = _mm512_cmpeq_epi8_mask(zmm, bytecmp);
        __mmask64  res2 = _mm512_cmpeq_epi8_mask(zmm2, bytecmp);
        if (res || res2) {
            mask++;
        }
        } else {
        __m128i mm = _mm_loadu_si128((__m128i*)(in+i));
        __m128i cmp = _mm_cmpeq_epi8(key, mm);
        mask = _mm_movemask_epi8(cmp);
        }

        if (mask != 00) {

            for (int p=0; p < incNum; p++) {

            if (in[i+p] != bytes[0]) continue;

            for (int j=0; j < bytelen; j++) {
                
                if (in[i+j+p] != bytes[j]) break;

                if (j == bytelen - 1) {
                    printf("[%lu] 0x%p [%p]\n", count++, ((unsigned char*)address + i+p), i+p);
                }

                continue;
            }

            }

        }
    }

    free(in);
}

typedef struct {
    void* address;
    WORD hour;
    WORD minute;
    struct LASTADDRESSDUMP* last;
} LASTADDRESSDUMP;

LASTADDRESSDUMP lastAddress[130];
int init = 0;

int storeLastDump(void* hProcess, void* address, int init, int list) {

    if (init == 0) {
        for (int i=0; i < 129; i++) {
            lastAddress[i].address = 00;
            lastAddress[i].last = 00;
        }
    }

    for (int i=0; i < 128; i++) {

        if (list == 999) {
        if (lastAddress[i].address == 0) break;
        printf("[%lu] 0x%p\t %u:%u\n", i, lastAddress[i].address, lastAddress[i].hour, lastAddress[i].minute);
        continue;
        }

        if (list != 0) {
            printf("[%lu] 0x%p\n", list, lastAddress[list].address);
            readRawAddr(hProcess, lastAddress[list].address, 999, 0, 0);
            break;
        }

        if (lastAddress[i].address == 00) {
            
            SYSTEMTIME lpSystemTime;
            GetLocalTime(&lpSystemTime);
            lastAddress[i].hour = lpSystemTime.wHour;
            lastAddress[i].minute = lpSystemTime.wMinute;
            
            lastAddress[i].address = address;

            if (i >= 1) {
                lastAddress[i - 1].last = &(lastAddress[i]);
            }
            break;
        }
    }

    return 0;
}

int checkCritcalSectionInternal() {

void* teb = __readgsqword(0x30);
unsigned long long res = *(unsigned long long**)((unsigned char*)teb + 0x1850);

printf("Lock struct: %p\n", res);                                            

for (int i=0; i < 8; i++) {
unsigned long long plockState = (*(unsigned long long**)(res + (i * 8)));
if (plockState == 0) {
    if (i == 0) return 1;
    return 0;
}
                                    
printf("Lock entry address: %p\n", plockState);
printf("Dbg info: %p\n", (*(unsigned long long**)(plockState)));
printf("idk: %p\n", (*(unsigned long*)(plockState + 8)));
printf("Thread lock count: %u\n", (*(wchar_t*)(plockState + 12)));
printf("Thread num: %lu\n", (*(unsigned long*)(plockState + 16)));
}

return 0;
}

unsigned char stdinIn[256];
int doScripting = 0;
int checkForScript(char* buff) {
    if (doScripting != 0) {
        if (doScripting == 2) {
            return 1;                            
        }
        strncpy(buff, stdinIn, 99);
        printf("%s\n", buff);
        doScripting = 2;
    }
    return 0;
}

int makeMusic(unsigned char* buff, int size) {
    void* hMod = LoadLibraryA("makeWavGlyph.dll");
    if (!hMod) return 0;
    int (*music)() = GetProcAddress(hMod, "music"); 
    music(buff, size);
    return 0;
}

// Dumping by struct type
// This following section is responsible for the struct dumping feature
typedef struct {
int num;
} offsetsEntry;

typedef struct {
    offsetsEntry ent[129];
} offsets;

char* getStructsFromFile(unsigned char* fileBuff, char* structName, offsets* out) {

    int currentNum = 0;
    int upUntil = 0;

    for (int i=0; ; i++) {
        
    if (upUntil+1 == 0x00) break;

    char line[150];
    
    // get each line
    int j;
    for (j=0; ; j++) {
        line[j] = fileBuff[j+upUntil];
        if (line[j] == 0x0A || line[j] == 0x0D || line[j] == 00) {
            line[j] = 00;
            break;
        }

    }

    if (line[0] == 'E' && line[1] == 'N' && line[2] == 'D') break;
    
    //printf("%s\n", &line);

    if (strncmp(&line, "struct", 5) == 0) {

        if (strncmp(line + 7, structName, strlen(structName)) == 0) {
        for (int p=0; ; p++) {
            if ((fileBuff[p+upUntil]) == ';') break;
            if ((fileBuff[p+upUntil]) == '0' && (fileBuff[p+upUntil+1]) == 'x') {
                
                if (atoi((fileBuff+p+upUntil+2))) {
                //printf("num: %lu - up %lu\n", atoi(fileBuff+p+upUntil+2), p);
                out->ent[currentNum++].num = atoi(fileBuff+p+upUntil+2);
                }

            }
        }
        }

    }

    upUntil += j+2;


    }
}

int readStructs(void* hProcess, void* address, char* name) {

    FILE* f = fopen("test.struct", "rb");
    if (!f) {
        printf("Failed to open file\n");
        return 3;
    }
    fseek(f, 0, SEEK_END);
    int size = ftell(f);
    fseek(f, 0, SEEK_SET);

    unsigned char* fileBuff = malloc(size);
    fread(fileBuff, 1, size, f);
    
    offsets in;
    for (int i=0; i < 128; i++) {
        in.ent[i].num = 00;
    }

    // printf("%s\n", name);
    // printf("%lu\n", strlen(name));

    getStructsFromFile(fileBuff, name, &in);

    int total = 0;
    for (int i=0; ; i++) {
        if (in.ent[i].num == 00) break;
        // printf("num: %lu\n", in.ent[i].num);
        total += in.ent[i].num;
    }

    int soFar = 0;
    for (int i=0; i < 128; i++) {
        if (in.ent[i].num == 00) break;
        
        unsigned char* buffer = malloc(in.ent[i].num);
        unsigned long res = 0;
        ReadProcessMemory(hProcess, (unsigned char*)address + soFar, buffer, in.ent[i].num, &res);
        printf("%lu:\t", i);

        for (int p=0; p < res; p++) {
            printf("%02X ", buffer[p]);
        }

        if (in.ent[i].num == 8 && (buffer[5] == 0x7F && buffer[6] == 00)) {
            unsigned long long outnflipped = 0;
            for (int z=0; z < 8; z++) {
                outnflipped = outnflipped << 8 | buffer[z];
            }

            printf("[0x%p]", _byteswap_uint64(outnflipped));
        } 

        if (mystrcmp(name, "DWORD") == 0 && in.ent[i].num == 4) {
        printf("[%lu]", _byteswap_ulong(*(unsigned long*)buffer));
        }

        if (mystrcmp(name, "wchar") == 0 && in.ent[i].num == 2) {
        if (myisprint(buffer[0])) {
        printf("[%c] ", buffer[0]);
        } else { 
        printf("%04X ", (*(wchar_t*)buffer));
        }
        }

        printf("\n");
        soFar += in.ent[i].num;
        free(buffer);
    }

    free(fileBuff);
    fclose(f);
    return 0;
}

int DumpStruct(void* hProcess, char* buff) {

    if (strncmp(buff, "struct", 6) == 0) {

        for (int i=0; i < 50; i++) {

            if (buff[i] == '0' && buff[i+1] == 'x') {
                
                ULONGLONG addr = 0;
                if (sscanf(buff+i, "%llx", &addr) != 1 || addr == 0) {
                printf("Error: invalid address '%s'\n", buff);
                return 1;
                }

                unsigned char name[128];
                for (int i=0; i < 128; i++) {
                    name[i] = 00;
                }

                for (int p=0; ; p++) {
                    if (p > 128) break;
                    if (buff[p+7] == 0x20) {
                        break;
                    }
                    name[p] = buff[p+7];
                }

                readStructs(hProcess, addr, name);
                break;
            }

        }
    }
    return 0;
}
// End of struct dumping

// Found this struct at 0x17cd. Ive mapped it and will write a paper on it.
// It is related to tls and dll metadata. If pointer == 00 then no Dlls have
// been loaded by the loader after startup via LoadLibrary.
int DllsWereLoaded(void* hProcess, int threadNum, int iteration) {

   void* hThread = OpenThread(THREAD_ALL_ACCESS, 0, threadNum);
   void* (*qit)() = (void*)GetProcAddress(GetModuleHandle("ntdll.dll"), "NtQueryInformationThread");

   unsigned char tbi[0x30];
   NTSTATUS status = qit(hThread, 0, &tbi, sizeof(tbi), NULL);

   if (!NT_SUCCESS(status)) return 2;

   unsigned long long teb = *(unsigned long long**)((unsigned char*)tbi + 8);
   printf("teb: 0x%p\n", teb);

   if (iteration == 0) { 
   printf("peb: 0x%p\n", (unsigned char*)teb - 0x1000);
   }

   unsigned long long pointer = 00;
   if (!ReadProcessMemory(hProcess, (unsigned char*)teb + 0x17c8, &pointer, sizeof(pointer), NULL)) return 3;

   unsigned char data[0x20];
   if (!ReadProcessMemory(hProcess, pointer, &data, sizeof(data), 0)) return 3;

   for (int i=0; i < 24; i+=8) {
    printf("%p\n", *(unsigned long long**)(data + i));

    if (i == 16) {
        unsigned long long DllBaseAddress = *(unsigned long long**)(data + i);

        unsigned long long dlladdr = 0;
        ReadProcessMemory(hProcess, (unsigned char*)DllBaseAddress + 0x10, &dlladdr, 500, 0);
        if (!dlladdr) continue;

        unsigned char dllBuff[1500];
        ReadProcessMemory(hProcess, dlladdr, &dllBuff, sizeof(dllBuff), 0);

        dumpPointersRaw(dllBuff, sizeof(dllBuff));

        unsigned long long pvariables = *(unsigned long long**)((unsigned char*)dllBuff + 0x218);
        if (!pvariables) continue;
        
        for (int p=0; ; p++) {
        unsigned long long pointertostring = 0;
        ReadProcessMemory(hProcess, pvariables + p*8, &pointertostring, sizeof(unsigned long long), 0);
        if (!pointertostring) break;

        unsigned char words[256];
        ReadProcessMemory(hProcess, pointertostring, &words, sizeof(words), 0);
        printf("%s\n", words);

        }
    }

   }

   CloseHandle(hThread);
   return 0;
}

// list fills as debugger progresses?? run a command and try
void* tlsLoaderInternal(int loadlibraryCheck) {

void* point = __readgsqword(0x17c8);
if (point == 00) return 0;

if (loadlibraryCheck == 1) return point;

printf("point: 0x%p\n", *(unsigned long long**)point);

void* next = *(unsigned long long**)point;  // pointer to tls slots

void* tlsSlot = *(unsigned long long**)((unsigned char*)next+8); // linked list go to next
                                                
for (int i=0; i < 200; i++) {                                                    
    printf("%02X ", *((unsigned char*)tlsSlot+i));  // print slot
}
printf("\n\n");

void* onto = *(unsigned long long**)((unsigned char*)tlsSlot);

LIST_ENTRY* head = (LIST_ENTRY*)onto;
LIST_ENTRY* cur = head->Flink;

for (int i=0; ; i++) {

    if (cur == head) {
        break;
    }

    printf("Loader TLS Entry: %p\n", ((unsigned char*)cur + i));

    unsigned long long dllStruct = *(unsigned long long**)((unsigned char*)cur + 16);
    printf("Dll struct: %p\n", *(unsigned long long**)((unsigned char*)cur + 16));

    for (int i=0; i < 24; i++) {
    printf("%02X ", *((unsigned char*)cur+i));  // print slot
    }
    printf("\n\n");
    cur = cur->Flink;
}

// void* check = *(unsigned long long**)((unsigned char*)onto+8);
// printf("%p\n", check);
// for (int i=0; i < 600; i++) {
//     printf("%02X ", *((unsigned char*)check+i));
// }



}

__declspec(dllexport) unsigned char apiOut[4096];
int apiDump(void* hProcess, void* base, int size, int Flags) {
    if (size > 4088) return 3;  // leave room for delim
    ReadProcessMemory(hProcess, base, &apiOut, size, 0);
    *(wchar_t*)(apiOut+size) = 0xADDE;  // Set end
    return 0;
}

// This buffer is exported and used for the API
__declspec(dllexport) unsigned char apiIn[1028];

// Check if API usage first
void* checkForAPIUsage(void* hProcess, int isAPI) {

if (isAPI == 0) return 0;

for (int i=0; i < sizeof(apiIn); i++) {
    apiIn[i] = 00;
}

while (*(wchar_t*)apiIn == 0000) {
if (*(wchar_t*)apiIn == 0xADDE) break;
Sleep(300);
}

if (apiIn[2] == '0' && apiIn[2+1] == 'x') {

unsigned char apiCopy[1028];
strcpy(apiCopy, apiIn+2);
zero(apiCopy, '\n');

ULONGLONG addr = 0;
if (sscanf(apiCopy, "%llx", &addr) != 1 || addr == 0) {
return 0;
}

apiDump(hProcess, addr, 500, 0);
}

return apiIn+2;
}

int ControlMotherShip(unsigned char* command, unsigned char* engineName, unsigned char* sessionName) {
    void* hMod = LoadLibraryA("glyphOverlay.dll");
    if (!hMod) {
    printf("Failed to load glyphOverlay.dll, taking you to the repo\n");
    Sleep(3000);
    sei.lpFile = L"https://github.com/sleepyG8/GlyphDbg/tree/main/libExamples";
    ShellExecuteExW(&sei); 
    return 3;
    }
    int (*motherShip)() = GetProcAddress(hMod, "mothership");
    motherShip(command, engineName, sessionName);
}

int doneScanningForRipRel = 0;
BOOL WINAPI ripRel(LPCVOID param) {
riprelcalls(hProcess, codeRegions->codeBounds[0].start, (unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start, 0, 0);
doneScanningForRipRel = 1;
return 0;
}

// Getting GUI data and fuzzer //
// Get a random num 16 bit
int getrand(int first, int maxNum) {
    unsigned long long rand = 00;
    unsigned long long rand2 = 00;
    int finalNum = 0;

    for (int p=0; ; p++) {
    _rdrand64_step(&rand);
    _rdrand64_step(&rand2);
    finalNum = (rand >> 56) << 8 | (rand2 >> 56);
    if ((finalNum) <= maxNum && (finalNum) >= first) return finalNum;
    }
}

int fuzzz = 0;
int sendToGui = 0;
int guiEditNum = 0;
unsigned char blockStream[4096];
BOOL CALLBACK EnumChild(HWND hwnd, LPARAM lParam) {
    
    unsigned short wname[128];
    GetClassNameW(hwnd, &wname, sizeof(wname));
    printf("child: %S\n", wname);
   
    // SendMessageA(hwnd, WM_SETTEXT, 0, "Hello This Gui has been hijacked");

    if (wcsstr(wname, L"EDIT") != 0 || wcsstr(wname, L"Edit") != 0) {    

    if (fuzzz == 1) {

        int LoopTimes = getrand(1, 10000);
        unsigned char* fuzzBuff = malloc(LoopTimes);

        printf("Sending %lu Bytes...\n", LoopTimes);
        for (int i=0; i < LoopTimes; i++) {
        fuzzBuff[i] = getrand(1, 200);
        }

        SendMessageA(hwnd, WM_SETTEXT, 0, fuzzBuff);
        SendMessageA(hwnd, WM_KEYDOWN, VK_RETURN, 0);
        SendMessageA(hwnd, WM_KEYUP, VK_RETURN, 0);
        SendMessageA(hwnd, WM_SETTEXT, 0, "");
        free(fuzzBuff);
        return 1;
    
    }

    if (sendToGui == 1) {
        if (guiEditNum != 0) {
        SendMessageA(hwnd, EM_REPLACESEL, 1, blockStream);
        for (int i=0; i < sizeof(blockStream); i++) {
            blockStream[i] = 00;
        }
        guiEditNum = 0;
        } else {
        guiEditNum++;
        }

        return 1;
    }

    int len = SendMessageA(hwnd, WM_GETTEXTLENGTH, 0, 0);
    char* buff = malloc(len + 1);
    SendMessageA(hwnd, WM_GETTEXT, len + 1, buff);
    printf("%s\n", buff);    
    printf("\nPrinted from %S [hwnd: %p]\n", wname, hwnd);
    free(buff);

    }

    return 1;
}

BOOL CALLBACK EnumProc(HWND hwnd, int Inid) {

    int pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);

    if (Inid == pid) {
    printf("[+] Window Handle: %p %lu\n\n", hwnd, pid);
    EnumChildWindows(hwnd, EnumChild, 0);
    }

    return 1;
}

int enumWindows(int id) {

    EnumWindows(EnumProc, id);

    return 0;
}

// Sending data to the glyph GUI
int firstGUIsearch = 0;
int gpid = 0; // GUI PID
int sendOutputToGui(char* data) {

    // Only Search on first Iteration
    if (firstGUIsearch == 0) {
    printf("Waiting for GUI...\n");
    Sleep(1000);
    gpid = GetProc(L"glyphGui.exe", 0);
    }
    
    firstGUIsearch = 1; // set flag to skip gui search

    if (gpid == 0) return 3;

    for (int i=0; i < 128; i++) {
        if (data[i] == 00) break;
        blockStream[i] = data[i];
    }

    sendToGui = 1;
    enumWindows(gpid);
    sendToGui = 0;
}

// Done with Gui stuff //

int DynamicDuo() {
    void* winMod = LoadLibraryA("GlyphAndWin.dll");
    if (!winMod) return 1;
    int (*send)() = GetProcAddress(winMod, "GlyphAndWin");
    int res = send();
    if (!res) {
        printf("Make sure windbg is started and attached\n");
        FreeLibrary(winMod);
        return 1;
    }
    FreeLibrary(winMod);
    return 0;
}

int oneeightfifty(void* hProcess, int tid) {

    void* hThread = OpenThread(THREAD_ALL_ACCESS, 1, tid);    

    void* (*qit)() = (void*)GetProcAddress(GetModuleHandle("ntdll.dll"), "NtQueryInformationThread");
    unsigned char tbi[0x30];
    NTSTATUS status = qit(hThread, 0, &tbi, sizeof(tbi), NULL);
    if (!NT_SUCCESS(status)) return 3;

    unsigned long long teb = *(unsigned long long**)((unsigned char*)tbi + 8);

    unsigned long long dest = (unsigned char*)teb + 0x1850;
    printf("Address: %p\n", dest);

    unsigned char derefDest[8];
    int res = 0;
    ReadProcessMemory(hProcess, dest, &derefDest, 8, &res);

    printf("1850: %p\n", *(unsigned long long**)(derefDest + 0));

    unsigned long long tmp = (unsigned char*)teb + 0x1720;
    printf("Address: %p\n", tmp);

    unsigned char Dest[256];
    ReadProcessMemory(hProcess, tmp, &Dest, 256, &res);

    for (int h=0; h < 256; h++) {
        printf("%02X ", Dest[h]);
    }

    unsigned char ou[24];
    ReadProcessMemory(hProcess, *(unsigned long long**)(derefDest + 0), &ou, sizeof(ou), 0);

    ou[7] = 00;
    ou[15] = 00;

    for (int i=0; i < 24; i++) {
        printf("%02X ", ou[i]);
    }
    printf("\n");
    
    printf("\nFlink: 0x%p\n", *(unsigned long long**)ou);
    printf("Blink: 0x%p\n", *(unsigned long long**)(ou+8));

    if (*(unsigned long long**)ou == 0) return 3;

    unsigned char bytes[128]; 
    ReadProcessMemory(hProcess, *(unsigned long long**)ou, &bytes, sizeof(bytes), 0);

    printf("Flag 1: %lu\n", *(DWORD*)(bytes + 0x0C));
    printf("Flag 2: %lu\n", *(DWORD*)(bytes + 0x0C + 4));
    printf("Thread Number: %lu\n", (*(DWORD*)bytes + 0x40));

    for (int i=0; i < 128; i++) {
        printf("%02X ", bytes[i]);
    }
    printf("\n");


    if (!ou) return 3;
    return 0;

}

int localStack() {

    unsigned long long* addr = _AddressOfReturnAddress();
    printf("%p - %p\n", *(unsigned long long**)addr, addr - 8);

    for (int i=0; i < 32; i++) {
        printf("%02X ", ((unsigned char*)addr - 8)[i]);
    }

    CONTEXT c;
    RtlCaptureContext(&c);

    printf("rsp: %p\n diff: %p\n", c.Rsp, ((unsigned char*)addr) - c.Rsp);

    return 0;

}

int printAsUnsignedChar(unsigned char* bytes, int len) {

    printf("\nC:\nunsigned char tmp[] = {");
    for (int i=0; i < len; i++) {
        if (i == len - 1) {
            printf("0x%02X };\n\n", bytes[i]);
            break;
        }
        printf("0x%02X, ", bytes[i]);
    }


}

int stealCode(void* hProcess, unsigned char* address, int len) {

    readRawAddr(hProcess, address, len, 0, 0);

    printf("\n\nasm:\n");
    for (int i=0; i < functions[0].size; i++) {
        if (functions[0].op[i].asm[0] == 00) break;
        printf("%s %s\n", functions[0].op[i].mnum, functions[0].op[i].asm);
    }

    unsigned char* out = malloc(len);
    ReadProcessMemory(hProcess, address, out, len, 0);
    printAsUnsignedChar(out, len);

    free(out);
    return 0;
}

typedef struct {
    unsigned char command[128];
    void* next;
} Chain;

Chain chain[10];

int commandChain(unsigned char* buff) {

    int currentChain = 0;
    int currentBuff = 0;

    for (int j=0; j < mystrlen(buff); j++) {

        if (currentChain >= 10) break;

        if (buff[j] == '&') {

            if (currentChain == 0) {
            strncpy(chain[currentChain].command, buff + currentBuff, j);
            } else {
            strncpy(chain[currentChain].command, buff + currentBuff, j - currentBuff);
            }

            currentChain++;

            currentBuff += j + 1 - currentBuff;
        }
    }

    if (currentBuff == 00) return 1;

    return 0;
}

char* runChain(char* command) {
    if (command[0] == 00) return NULL;
    return command;
}

// normal tls slots
int tlsSlots(void* hProcess, int threadNum) {

   void* hThread = OpenThread(THREAD_ALL_ACCESS, 0, threadNum);
   void* (*qit)() = (void*)GetProcAddress(GetModuleHandle("ntdll.dll"), "NtQueryInformationThread");

   unsigned char tbi[0x30];
   NTSTATUS status = qit(hThread, 0, &tbi, sizeof(tbi), NULL);
   if (!NT_SUCCESS(status)) return 2;

   unsigned long long teb = *(unsigned long long**)((unsigned char*)tbi + 8);

    unsigned long long bytes = 0;
    ReadProcessMemory(hProcess, (unsigned char*)teb + 0x1480, &bytes, sizeof(bytes), 0);

    int count = 0;
    for (int i=0; i < 64; i++) {
        unsigned long long tmp = 0;
        ReadProcessMemory(hProcess, (((unsigned char*)teb + 0x1480) + i*8), &tmp, 8, 0);

        if (!tmp) continue;
        
        printf("slot # %lu [0x%p]:\t%p\n", i, (((unsigned char*)teb + 0x1480) + i*8), tmp);
    } 

    if (!count) return 1;

    return 0;
}

int CheckForUnlinkedDll() {

    return 0;
}

// undocumented tick count in TEB. I found this in foundry.exe
int tickCount(void* hand) {

    unsigned char* teb = (unsigned char*)peb.pebaddr + 0x1000;

    unsigned char buff[128] = {0};
    int res;

    ReadProcessMemory(hand, (teb + 0x2c8), &buff, sizeof(buff), &res);

    unsigned char tmp[128] = {0};
    ReadProcessMemory(hand, *(unsigned long long**)buff, &tmp, 128, &res);

    //printf("hours: %.2f\n", *(DWORD*)((unsigned char*)tmp + 0x20) / (1000.0 * 60 * 60));
    //printf("days: %.2f\n", *(DWORD*)((unsigned char*)tmp + 0x20) / (1000.0 * 60 * 60) / 24);

    unsigned long long t = *(unsigned long long*)((unsigned char*)tmp + 0x20);
    double procCount = *(unsigned long long*)((unsigned char*)tmp + 0x20) / (1000.0 * 60 * 60) / 24;
    double actualCount = GetTickCount64() / (1000.0 * 60 * 60) / 24;
    printf("Process has been running for %.2f days\n", actualCount - procCount);

    //printf("teb one: %.2f\n", t / (1000.0 * 60 * 60) / 24);
    //printf("kuser: %.2f\n", GetTickCount64() / (1000.0 * 60 * 60) / 24);

    // for (int i=0; i < res; i++) {
    //     printf("%02X ", tmp[i]);
    // }


}

// needs linux server running on wsl
int emailResults(char* email, char* message, wchar_t type) {

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);

    SOCKADDR_IN dat;
    dat.sin_family = AF_INET;
    dat.sin_addr.S_un.S_addr = inet_addr("127.0.0.1");
    dat.sin_port = htons(8080);

    if (connect(sock, &dat, sizeof(SOCKADDR_IN)) == -1) {
        printf("Error connecting\n");
        return 1;
    }

    unsigned char out[0x4000];
    out[0] = type & 0xFF;
    out[1] = type >> 8 & 0xFF;
    snprintf(out+2, 0x4000, "%s\r\n%s\r\n.\r\nQUIT\r\n", email, message);

    send(sock, out, strlen(out), 0);

    printf("Sent email...!\n");

    closesocket(sock);

    return 0;

}

int chat() {

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);

    SOCKADDR_IN dat;
    dat.sin_family = AF_INET;
    dat.sin_addr.S_un.S_addr = inet_addr("127.0.0.1");
    dat.sin_port = htons(portNum);

    if (connect(sock, &dat, sizeof(SOCKADDR_IN)) == -1) {
        printf("Error connecting\n");
        return 1;
    }

    while(1) {

    unsigned char cmd[1024] = {0};
    printf("ai: ");
    fgets(&cmd, sizeof(cmd), stdin);

    if (strncmp(cmd, "/clear", 6) == 0) {
        printf("\033[2J");
        continue;
    }

    if (strncmp(cmd, "/exit", 5) == 0) {
        closesocket(sock);
        return 0;
    }

    printf("\n");
    cmd[strlen(cmd) - 1] = 00;

    unsigned char sendData[0x1000];
    snprintf(sendData, sizeof(sendData), "{\"model\":\"%s\",\"messages\":[{\"role\":\"user\",\"content\":\"%s\"}]}", model, &cmd);

    const char string[4096];
    snprintf(string, sizeof(string),
    "POST /v1/chat/completions HTTP/1.1\r\n"
    "Host: 127.0.0.1:%s\r\n"
    "Content-Type: application/json\r\n"
    "Content-Length: %lu\r\n"
    "\r\n"
    "%s", 
    portchar, strlen(sendData), sendData);

    if (send(sock, string, strlen(string), 0) == -1) {
        printf("Error sending\n");
        return 1;
    }

    unsigned char inBuff[0x1000] = {0};
    
    int size = recv(sock, inBuff, sizeof(inBuff), 0);

    int doit = 0;
    for (int p=0; p < size; p++) {
        if (strncmp(inBuff+p, "total_tokens\":", 14) == 0) {
            doit = 1;
        }
    }

    if (doit == 0) {
    size += recv(sock, (inBuff + size), sizeof(inBuff) - size, 0);
    }

    for (int i=0; i < size; i++) {
        if (strncmp(inBuff + i, "content\":\"", 10) == 0) {
        for (int j=0; ; j++) {
            if (inBuff[i+10+j] == '\\' && inBuff[i+10+j+1] == 'n') {
                printf("\n");
                i++;
                continue;
            }

            if (strncmp(inBuff+i+10+j, "\",\"", 3) == 0) break;
            printf("%c", inBuff[i+10+j]);
        }
        }
    }

    printf("\n");

    }

    return 0;
}

RAWINPUTDEVICE Rid = {0};

int isone = 0;
int pressTime = 0;
int lastPress = 0;

// reference: https://github.com/kamektx/TouchpadGestures_Advanced/blob/develop/TGA_Win32/HidManager.cpp
// trackpad gestures
LRESULT CALLBACK trackPadCallback(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {

switch (uMsg) {

case WM_INPUT: {

    pressTime++;
    
    int size = 0;
    
    GetRawInputData((HRAWINPUT)lParam, RID_INPUT, NULL, &size, sizeof(RAWINPUTHEADER));

    RAWINPUT* dat = malloc(size);

    GetRawInputData((HRAWINPUT)lParam, RID_INPUT, dat, &size, sizeof(RAWINPUTHEADER));

    RAWHID* raw =  &dat->data.hid;

    unsigned char* res = raw->bRawData; 

    isone = res[1];
    if (isone == 1) {

    // for (int p=0; p < raw->dwSizeHid * raw->dwCount; p++) {
    //     printf("%02X ", res[p]);
    // }

    // if (res[8] !=0 || res[10] != 0) {
    //     printf("Two fingers!\n");
    // }

    //printf("type: %p size: %p\n", dat->header.dwType, dat->header.dwSize);
    //printf("x: %p\ty: %p\n", res[3], res[5]);

    if (lastPress == res[3] && (res[3] == 1)) {
        chat();
        lastPress = 0;
    }

    lastPress = res[3]; // set last coord

    pressTime = 0;

    }

    free(dat);

    break;
    
}


}

}

int TrackPadTracker() {

    const wchar_t CLASS_NAME[] = L"BasicWindowClass"; 

    WNDCLASS wc = {0};
    wc.lpfnWndProc   = trackPadCallback;
    wc.hInstance     = GetModuleHandle(NULL);
    wc.lpszClassName = CLASS_NAME;
    wc.hbrBackground = (HBRUSH)CreateSolidBrush(RGB(0, 0, 0));
    wc.hCursor       = LoadCursor(NULL, IDC_ARROW);
    wc.hIcon         = LoadIconA(wc.hInstance, 101);
    wc.style         = CS_HREDRAW | CS_VREDRAW;

    RegisterClass(&wc);

    HWND hwnd = CreateWindowEx(0, CLASS_NAME, L"_Blank:", WS_OVERLAPPEDWINDOW, 0, 0, 800, 500, NULL, NULL, wc.hInstance, NULL);

    Rid.usUsagePage = 0x0D;
    Rid.usUsage = 0x05;
    Rid.dwFlags = RIDEV_INPUTSINK;
    Rid.hwndTarget = hwnd;

    if (RegisterRawInputDevices(&Rid, 1, sizeof(Rid)) == FALSE) {
        return -1;
    }

    MSG msg = {0};
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }


    return 0;


}

// Learned this from reversing RadeonSoftware.exe and stumbled on the graphics subsystem
int getGPUInfo() {

HWND desktop = GetDesktopWindow();
HDC hdc = GetDC(desktop);

D3DKMT_OPENADAPTERFROMHDC in;
in.hDc = hdc;
in.hAdapter = 0;

NTSTATUS stat = D3DKMTOpenAdapterFromHdc(&in);
if (stat != 0) return 1;

printf("Handle to GPU Adapter:\t %p\n", in.hAdapter);
// printf("%p\n", in.VidPnSourceId);

unsigned char out[4096] = {0};
D3DKMT_QUERYADAPTERINFO  info = {
    .hAdapter = in.hAdapter,
    .pPrivateDriverData = &out,
    .PrivateDriverDataSize = 4096,
    .Type = 0
};

stat = D3DKMTQueryAdapterInfo(&info);
if (stat != 0) {
    printf("nt error %lu\n", stat);
    return 1;
}

// for (int p=0; p < sizeof(out); p++) {
//     printf("%02X ", out[p]);
// }

D3DKMT_UMDFILENAMEINFO infoOut = {0};

info.hAdapter = in.hAdapter;
info.pPrivateDriverData = &infoOut;
info.PrivateDriverDataSize = sizeof(D3DKMT_UMDFILENAMEINFO);
info.Type = 1;

stat = D3DKMTQueryAdapterInfo(&info);
if (stat != 0) {
    printf("nt error %lu\n", stat);
    return 1;
}

printf("Registry Location:\t%S\n", out+62);
printf("Driver Loader:\t\t%S\n", infoOut.UmdFileName);

unsigned char bytes[8192] = {0};

info.hAdapter = in.hAdapter;
info.pPrivateDriverData = &bytes;
info.PrivateDriverDataSize = sizeof(bytes);
info.Type = 65;

stat = D3DKMTQueryAdapterInfo(&info);
if (stat != 0) {
    printf("nt error %lu\n", stat);
    return 1;
}

printf("GPU Name:\t\t%S\n", bytes);

DWORD version = 0;

info.hAdapter = in.hAdapter;
info.pPrivateDriverData = &version;
info.PrivateDriverDataSize = 4;
info.Type = 13;

stat = D3DKMTQueryAdapterInfo(&info);

printf("Version:\t\t%lu\n", version);

unsigned char openglInfo[528];

info.hAdapter = in.hAdapter;
info.pPrivateDriverData = &openglInfo;
info.PrivateDriverDataSize = 528;
info.Type = 2;

stat = D3DKMTQueryAdapterInfo(&info);

printf("opengl driver:\t\t%S\n", openglInfo);

// for (int y=0; ; y+=8) {

// unsigned char* bytes = malloc(y);

// info.hAdapter = in.hAdapter;
// info.pPrivateDriverData = &bytes;
// info.PrivateDriverDataSize = y;
// info.Type = 2;

// stat = D3DKMTQueryAdapterInfo(&info);
// if (stat != 0) {
//     free(bytes);
//     printf("skipping %lu\n", y);
//     continue;
// }

// printf("It worked on %lu\n", y);

// for (int p=0; p < y; p++) {
//     printf("%02X ", bytes[p]);
// }

// break;

// }


ReleaseDC(desktop, hdc);


}

int netData(void* handle) {

    for (int i=0; i < currentRemoteDllCount; i++) {
        if (wcscmp(remoteDLLInfo[i].dllName, L"C:\\Windows\\System32\\WS2_32.dll") == 0) {
            void* address = remoteDLLInfo[i].dataStart + 0xDB0;

            printf("Web MetaData (Linked List): 0x%p\n", address);

            unsigned long long mem;
            ReadProcessMemory(handle, ((unsigned char*)address)+0x0000000000000168, &mem, sizeof(mem), 0);
            printf("ntdll: 0x%p\n", mem);

            


            break;
        }
    }



}

int bruteForceIOCTL(unsigned char* path) {

    HANDLE file = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, FILE_READ_ATTRIBUTES, 0);

    if (file == -1) {
        printf("Error Obj Handle: %lu\n", GetLastError());
        return 0;
    }

    for (int p=0; p < 2000000; p++) {
    int res = 0;
    unsigned char out[0x1000] = {0};
    if (!DeviceIoControl(file, p, 0, 0, out, 0x1000, &res, 0)) {
        if (GetLastError() != 1) {
            printf("Possible IOCTL at %p\t res: %lu\n", p, res);
            continue;
        }
    continue;
    }

    printf("Success on: %p\t res: %lu\n", p, res);

}

}

int getmemregions(unsigned char* address, int size) {
    MEMORY_BASIC_INFORMATION lpBuffer;
    VirtualQuery(address, &lpBuffer, size);

    printf("0x%p\tType: %p\n", address, lpBuffer.Protect);

    return 0;
}

typedef struct {
    DWORD one;
    DWORD two;
    DWORD three;
} instruct;

int getDiskSizeUndocumented() {

    unsigned char name[256];
    void* first = FindFirstVolumeA(&name, 256);

    while (first != 1) {
    first = FindNextVolumeA(first, &name, 256);
    }

    name[mystrlen(name) - 1] = 00;
        
    HANDLE file = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, FILE_READ_ATTRIBUTES, 0);

    if (file == -1) {
        printf("Error %lu\n", GetLastError());
        return 0;
    }

    int res = 0;
    unsigned char tmp[0x28] = {0};
    if (!DeviceIoControl(file, 0x700A0, 0, 0, &tmp, 0x28, &res, 0)) {
        printf("Error %lu\n", GetLastError());
    }

    // for (int y=0; y < 0x28; y++) {
    //     printf("%02X ", tmp[y]);
    // }

    unsigned long long wow = *(unsigned long long**)(tmp+24);

    printf("Disk Size (GB): %lu\n", wow / 1000000000);
    //printf("idk: %lu\n", *(unsigned long*)tmp);

    unsigned char twotmp[0x58] = {0};
    if (!DeviceIoControl(file, 0x70020, 0, 0, &twotmp, 0x58, &res, 0)) {
        printf("Error %lu\n", GetLastError());
    }

    // for (int y=0; y < 0x58; y++) {
    //     printf("%02X ", twotmp[y]);
    // }

    printf("Free Space: %lu\n", *(unsigned long*)(twotmp + 0x10) / 1000000);
    printf("Space Used (GB): %lu\n", wow / 1000000000 - (*(unsigned long*)(twotmp + 0x10) / 1000000));
    printf("File Time: %p\n", *(unsigned long long**)(twotmp + 0x38));

    unsigned char tmpnew[0x128] = {0};
    instruct in = {
        .one = 0,
        .two = 0,
        .three = 0
    };

    if (!DeviceIoControl(file, 0x2D1400, &in, 0xc, &tmpnew, 0x128, &res, 0)) {
        printf("Error %lu\n", GetLastError());
    }

    // for (int y=0; y < 0x128; y++) {
    //     printf("%02X ", tmpnew[y]);
    // }

    printf("\n-- Device Info --\n");
    printf("SSD Name: %s\n", tmpnew+0x39);
    printf("Firmware Version: %s\n", tmpnew+0x7A);
    printf("Serial Number: %s\n", tmpnew+0x8B);
    printf("Bus Type: %p\n", *(unsigned long long**)(tmpnew+0x1C));

    //0x2d1080

    CloseHandle(file);

}

LARGE_INTEGER fq, co, end;
LPVOID fiberMain = 0;
BOOL WINAPI debug(LPCVOID param) {

    STARTUPINFO si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    wchar_t *process = param;

    logo();
    
    // ATTACH stuff
    if (wcscmp(process, L"-c") == 0) {
        pi.dwProcessId = GetProc(secondParam, 0);
        pi.dwThreadId = threadid;
        if (pi.dwProcessId != 0 && pi.dwThreadId != 0) {
        wprintf(L"\x1b[92m[+]\x1b[0m \033[35mDebugging %s %lu:\033[0m\n", secondParam, pi.dwProcessId);
        } else {
        printf("Error Wrong Process Name\n");
        }

        } else if (wcscmp(process, L"-id") == 0) {  // Connect
        pi.dwProcessId = wcstol(secondParam, NULL, 10);
        //printf("%lu\n", pi.dwProcessId);
        GetProc(NULL, pi.dwProcessId);
        pi.dwThreadId = threadid;
        if (pi.dwProcessId == 0 && pi.dwThreadId == 0) return 0;
        
        wprintf(L"\x1b[92m[+]\x1b[0m \033[35mDebugging %s:\033[0m\n", secondParam);

       } else { // START process stuff
        // Notify Peb walk to stall for peb to be filled by the kernel
        isStartup = 1;
        if (CreateProcessW(process, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        wprintf(L"\x1b[92m[+]\x1b[0m \033[35mDebugging %ws:\033[0m\n", param);
        } else {
            writeCon("Wrong path...\n");
            return 1;
        }
        
        }

        ////////////////////////////////////////////////////////////////////////////////////////////////
        //                                     Start of main Engine                                   // 
        ////////////////////////////////////////////////////////////////////////////////////////////////
        
        hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_ALL_ACCESS | PROCESS_SUSPEND_RESUME , FALSE, pi.dwProcessId);
        if (!hProcess) {
            printf("Problem starting the debugger %lu\n", mygetlasterror());
        } else {

            typedef void* (__stdcall *pNtResumeProcess)(void* hProc);
            pNtResumeProcess resume = (pNtResumeProcess)GetProcAddress(GetModuleHandle("ntdll.dll"), "NtResumeProcess");

            NTSTATUS stat = resume(hProcess);

            DWORD threadId = pi.dwThreadId;
            
            if (threadId == NULL) {
                writeCon("Error getting the thread ID...\n");
                return FALSE;
            } 
       
            // Dumping Registers
            getThreads(threadId);

            // Getting PEB / Startup info
            // Loading the Import struct
            // I needed this to gracefully exit on bad reads
            if (GetPEBFromAnotherProcess(hProcess, pi.dwThreadId, pi.dwProcessId) == 1 && getRemoteImports(hProcess, NULL, 0, 0) != 1) {

            // for hooking
            if (doHook == 1) {
                hookApi(hProcess, hookfuncname);
            }

            // Getting function boundaries
            getExceptionDir(hProcess, 0);

            // Getting sections
            getVariables(pi.dwProcessId, 1);

            // finding all calls/jmps
            int Size = (unsigned char*)codeRegions->codeBounds[0].end - (unsigned char*)codeRegions->codeBounds[0].start;
            findJmp(hProcess, codeRegions->codeBounds[0].start, Size);

            // Make startup cleaner with a thread handling rip rel call tracing
            void* ripRelThread = CreateThread(0, 0, ripRel, 0, 0, 0);

            // Getting pointers from .data
            for (int i=0; i < 10; i++) {
            if (mystrcmp(codeRegions->codeBounds[i].name, ".data") == 0) {
                int Size = (unsigned char*)codeRegions->codeBounds[i].end - codeRegions->codeBounds[i].start;
                getDataPointers(hProcess, codeRegions->codeBounds[i].start, Size);
                }
            }

            } else {
                printf("Reconnect with -c for all features.\n");
                pNtTerminateProcess NtTerminateProcess = (pNtTerminateProcess)GetProcAddress(GetModuleHandle("ntdll.dll"), "NtTerminateProcess");
                NtTerminateProcess(NULL, 0);
                return 0;
            }

            printf("\x1b[92m[+]\x1b[0m Thread ID: %lu\n", threadId);

            tickCount(hProcess);    

            // if -b is found set a breakpoint on that import (breakBuff)
            if (breakpointSet) {
                
                HANDLE hFile = CreateFileA("break.dll", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (!hFile) {
                    printf("Please place break.dll into working directory...\n");
                    return 1;
                }
                char path[128];
                GetFinalPathNameByHandleA(hFile, path, sizeof(path), 0);

                injectBridge(hProcess, path);
                fillPack("Debug Handler", 0, NULL);

                void* address = 0;       
                for (int i=0; i < countImport; i++) {
                    if (mystrcmp(imports[i].name, breakBuff) == 0) {
                        printf("Setting bp on %s\n", imports[i].name);
                        address = imports[i].address;
                        break;
                    }
                }

                BreakPoint(hProcess, address);
                writeCon("BreakPoint Set...\n");
            }

            void* hotkeyThread = CreateThread(0, 0, hotKeys, hProcess, 0, 0);   // for hotkeys
            
            ////////////////////////////////////////////////////////////////////
            // Each mystrcmp() is a feature, go down the list                   //
            ////////////////////////////////////////////////////////////////////
            
            int currentRun = 0;
            int isChain = 0;
            void* trackThread = 0;

                while (1) {   
                            
                            if (clipSniper == 1) {  // Clip sniper
                             clipHandle = CreateThread(NULL, 0, clipThread, hProcess, NULL, NULL);
                             if (clipHandle) {
                                fillPack("Clip", 0, clipHandle);
                                writeCon("Clipboard is being sniped for addressess! Anything starting with 0x\n");
                                clipSniper = 0;
                                clipRan = 1;
                             }

                            }
                            
                            writeCon("\033[35mGlyphDbg>>\033[0m");

                            unsigned char tmp[128];
                            unsigned char* buff = tmp;

                            clrCache(buff, 128);

                            // Check if we are in a chain else run normal cmdline loop or script or api
                            if (currentRun == 0) {

                            // isAPI is a flag for both api usage and for the GUI
                            // dont worry, at the cost of an extra call, the gui api
                            // will gracefully return 3 if the GUI is not running.
                            buff = checkForAPIUsage(hProcess, isAPI);
                            if (buff == 0) {  // Normal CLI loop "fallback"
                            allocStdin(AllocatedRegion, offsetHandles + 200, stdin);
                            buff = (char*)readAlloc(AllocatedRegion, offsetHandles + 200);
                            }

                            zero(buff, '\n');

                            // If stdin is sent in do this. This is for overhauling 
                            // the cmdline buffer with the piped in data.
                            if (checkForScript(buff) == 1) {
                                QueryPerformanceCounter(&end);
                                double elapsedMs = (double)(end.QuadPart - co.QuadPart) * 1000.0 / fq.QuadPart;
                                printf("\nScript Ran %.6f\n", *(unsigned long long*)&elapsedMs);
                                SwitchToFiber(fiberMain);
                            }

                            // Loading Optional dll for history, tutorial, cmd storage, more to come
                            if (cmdPacksStartup == 0) {
                                int res = loadCmdPack(buff, 0, 1);
                                cmdPacksStartup = res; // res is supposed to be 1
                            } 
                            
                            // If loaded dont do startup also this catches the !edit hot swap
                            if (cmdPacksStartup == 1 && cmdMod){
                                loadCmdPack(buff, 0, 0);
                            }

                            }


                            // if previous chain ran do this
                            if (isChain == 1) {

                                // reset cmdline
                                if (chain[currentRun].command[0] == 00) {

                                    for (int h=0; h < 10; h++) {
                                        for (int o=0; o < 128; o++) {
                                            chain[h].command[o] = 00;
                                        }
                                    }

                                    currentRun = 00;
                                    isChain = 00;
                                    continue;
                                }

                                char* string = runChain(chain[currentRun++].command);
                                strcpy(buff, string);  

                            } else if (commandChain(buff) == 0) { // check if commandChain return 0
                                char* string = runChain(chain[currentRun++].command);
                                strcpy(buff, string);
                                isChain = 1;
                            }

                            
                            //Check if its up and running still
                            // if (procCheck(secondParam, pi.dwProcessId) == 1) {
                            //     if (process[0] != 'C') {
                            //     writeCon("Process has been killed by external force\n");
                            //     pNtTerminateProcess NtTerminateProcess = (pNtTerminateProcess)GetProcAddress(GetModuleHandle("ntdll.dll"), "NtTerminateProcess");
                            //     if (!NtTerminateProcess) return FALSE;
                            //     NTSTATUS status = NtTerminateProcess(NULL, 0);
                            //     return 0;
                            //     }
                            // }

                            if ((unsigned char*)buff[0] != 00) {

                                if (buff[0] == '?' && buff[1] != '?') {
                                    getHelp(buff);
                                    continue;
                                }
                                        
                                if (mystrcmp(buff, "!reg") == 0) {
                                    printf("Process ID: %lu\n", pi.dwProcessId);
                                    printf("Thread ID: %lu\n", pi.dwThreadId);
                                    printf("RIP: 0x%016llX\n", context.Rip);
                                    printf("RAX: 0x%016llX\n", context.Rax);
                                    printf("RBX: 0x%016llX\n", context.Rbx);
                                    printf("RCX: 0x%016llX\n", context.Rcx);
                                    printf("RDX: 0x%016llX\n", context.Rdx);
                                    printf("R8:  0x%016llX\n", context.R8);
                                    printf("R9:  0x%016llX\n", context.R9);
                                    continue;
                                }
                            
                                else if (mystrcmp(buff, "!attr") == 0) {

                                //geting object info
                                typedef NTSTATUS (NTAPI *pNtQueryObject)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
        
                                HMODULE hNtDll = LoadLibrary("ntdll.dll");
                                pNtQueryObject NtQueryObject = (pNtQueryObject)GetProcAddress(hNtDll, "NtQueryObject");
    
                                PUBLIC_OBJECT_BASIC_INFORMATION objInfo;
    
                                // HANDLE hObject = GetCurrentProcess();
                                ULONG size;
                                NTSTATUS status = NtQueryObject(hProcess, ObjectBasicInformation, &objInfo, sizeof(objInfo), &size);
        
                                if (!GetSecurityDescriptor(hProcess)) {
                                    printf("error\n");
                                }

                                printf("\x1b[92m[+]\x1b[0m Object Attributes: %i\n", objInfo.Attributes); 
                                printf("\x1b[92m[+]\x1b[0m Granted Access: %08X\n", objInfo.GrantedAccess);
                                printf("\x1b[92m[+]\x1b[0m Handle count: %lu\n", objInfo.HandleCount); 
                                continue;  
                                } 

                                else if (mystrcmp(buff,"!peb") == 0) {
                                    printf("\x1b[92m[+]\x1b[0m peb already retrieved\n");
                                    printf("\x1b[92m[+]\x1b[0m Peb address: 0x%p\n", peb.pebaddr);
                                    continue;
                                }

                                else if (mystrcmp(buff, "exit") == 0) {
                                    printf("See ya!\n");
                                    SwitchToFiber(fiberMain);         
                                }

                                else if (mystrcmp(buff, "!params") == 0) {
                                   
                                    if (peb.BeingDebugged == 0) {
                                        printf("debugged?: No\n");
                                    }
                                    printf("\x1b[92m[+]\x1b[0m Peb address: 0x%p\n", peb.pebaddr);
                                    wprintf(L"\x1b[92m[+]\x1b[0m Path: %ls\n", imagePath);
                                    continue;
                                }

                                else if (mystrcmp(buff, "clear") == 0) {
                                    printf("\x1B[2J"); 
                                    continue;                            
                                   }
/////////-HELP-/////////
                                else if (mystrcmp(buff, "help") == 0) {
                                    printHelp();
                                    continue;
                                }

                                else if (mystrcmp(buff, "!proc") == 0) {
                                    printf("\x1b[92m[+]\x1b[0m Listing system wide process information:\n");
                                    listProcesses(0, 0);
                                    continue;
                                }

                                // bit stuff
                                else if (mystrcmp(buff, "!bit") == 0) {
                                    printf("\x1b[92m[+]\x1b[0m Is Protected Process?: %lu\n", pbi.IsProtectedProcess);
                                    printf("\x1b[92m[+]\x1b[0m Is PPL?: %lu\n", pbi.IsProtectedProcessLight);
                                    printf("\x1b[92m[+]\x1b[0m Uses Large Pages?: %lu\n", pbi.ImageUsesLargePages);
                                    printf("\x1b[92m[+]\x1b[0m IsImageDynamicallyRelocated?: %lu\n", pbi.IsImageDynamicallyRelocated);
                                    continue;
                                } 
                                
                                // Check for VEH in remote process
                                else if (mystrcmp(buff, "!veh") == 0) {
                                    printf("\x1b[92m[+]\x1b[0m VEH: %lu\n", (DWORD)pbi.ProcessUsingVEH);
                                    continue;
                                }

                                // Check memory protections
                                else if (mystrcmp(buff, "!mbi") == 0) {
                                    printf("\x1b[92m[-]\x1b[0m Which addr to get?\n");
                                    allocStdin(AllocatedRegion, offsetHandles + 800, stdin);
                                    char* breakBuffer = readAlloc(AllocatedRegion, offsetHandles + 800);
                                    breakBuffer[strcspn(breakBuffer, "\n")] = '\0';
                                    getMBI(hProcess, breakBuffer, 1);
                                    continue;
                                }

                                // else if (mystrcmp(buff, "!break") == 0) {                             
                                //     printf("\x1b[92m[-]\x1b[0m Which address to break at?\n"); 
                                //     offsetHardwareBreak = allocStdin(AllocatedRegion, offsetHandles + 300, stdin);
                                //     char* breakBuffer = readAlloc(AllocatedRegion, offsetHandles + 300);
                                //     breakBuffer[strcspn(breakBuffer, "\n")] = '\0';
                                //     DWORD64 address = strtoull(breakBuffer, NULL, 0);
                                //     if (!breakpoint( pi.dwThreadId , address, hProcess)) {
                                //         printf("failed to set breakpoint, protected memory region.\n");
                                //     }
                                //     continue;
                                // }
                                
                                // Get current register state dump
                                 else if (mystrcmp(buff, "!getreg") == 0) {
                                        printf("Dumping Thread #%lu\n", threadId);
                                        if (!getThreads(threadId)) {
                                            printf("error getting threads\n");
                                        }
                                        continue;
                                    }
                                // CPU info
                                    else if (mystrcmp(buff, "!cpu") == 0) {
                                        if (!Getcpuinfo()) {
                                            printf("error %lu", mygetlasterror());
                                        }
                                        continue;
                                    }
                                // Dump raw bytes by address
                                    else if (mystrcmp(buff, "!dump") == 0) {
                            
                                        printf("Which addr to get?\n");

                                        offsetDump = allocStdin(AllocatedRegion, offsetHandles + 100, stdin);

                                        BYTE* breakBuffer = readAlloc(AllocatedRegion, offsetHandles + 100);
                                        
                                        breakBuffer[strcspn(breakBuffer, "\n")] = '\0';

                                        // Had to add for correct formating
                                        ULONGLONG addr = 0;
                                        if (sscanf(breakBuffer, "%llx", &addr) != 1 || addr == 0) {
                                        printf("Error: invalid address '%s'\n", breakBuffer);
                                        continue;
                                        }

                                        char bytes2Read[100];
                                        writeCon("How many bytes to read? (Press enter to read till end of function)\n");
                                        fgets(bytes2Read, 99, stdin);

                                        bytes2Read[strcspn(bytes2Read, "\n")] = '\0';

                                        DWORD bytesNum = strtoul(bytes2Read, NULL, 10);

                                        if (bytesNum == 0) {
                                            bytesNum = 999;
                                        }

                                        // Read Raw function 
                                        if (!readRawAddr(hProcess, (LPVOID)addr, bytesNum, 0, 0)) {
                                        printf("Error invalid address\n");
                                        }
                                        
                                        continue;
                                    }

                                    // else if (mystrcmp(buff, "!cc") == 0) {
                                    //    
                                    //     char breakBuffer[100] = {0};
                                    //     if (!breakBuffer) {
                                    //     printf("Memory allocation error\n");
                                    //     }
                                    //
                                    //     printf("Which function to break at? (Ex: GetProcAddress)\n");
                                    //
                                    //     if (!fgets(breakBuffer, 99, stdin)) {
                                    //      printf("buffer to large\n");
                                    //     }
                                    //
                                    //     breakBuffer[strcspn(breakBuffer, "\n")] = '\0';
                                    //
                                    //    if (!getRemoteImports(hProcess, breakBuffer, 0, 0)) {
                                    //     printf("Error setting the breakpoint at %s\n", breakBuffer);
                                    //    }
                                    //
                                    //    continue;
                                    // }
                                    //
                                    // else if (mystrcmp(buff, "!ccraw") == 0) {
                                    //
                                    //     char breakBuffer[100] = {0};
                                    //     if (!breakBuffer) {
                                    //     printf("Memory allocation error\n");
                                    //     }
                                    //
                                    //     printf("Which address to break at? (Ex: 0x00007FFCEFEF7C60)\n");
                                    //
                                    //     if (!fgets(breakBuffer, 99, stdin)) {
                                    //      printf("buffer to large\n");
                                    //     }
                                    //
                                    //     breakBuffer[strcspn(breakBuffer, "\n")] = '\0';
                                    //
                                    //     // convert string to address 
                                    //     void* targetAddress = (void*)strtoull(breakBuffer, NULL, 0);
                                    //
                                    //     BYTE cc[5] = {0xCC, 0xCC, 0xCC, 0xCC, 0xCC};
                                    //     if (!WriteProcessMemory(hProcess, targetAddress, cc, sizeof(cc), NULL)) {
                                    //         printf("Failed to write breakpoint at %s: error %lu\n", breakBuffer, mygetlasterror());
                                    //     } else {
                                    //         printf("Wrote a breakpoint at %s\n", breakBuffer);
                                    //     }
                                    //
                                    //     continue;
                                    // }
                                    //

                                    // Get section data 
                                    else if (mystrcmp(buff, "!var") == 0) {
                                        if (!getVariables(pi.dwProcessId, 0)) {
                                            printf("Error enumerating sections\n");
                                            }
                                        continue;
                                    }

                                    else if (mystrcmp(buff, "kill") == 0) {
                                       pNtTerminateProcess NtTerminateProcess = (pNtTerminateProcess)GetProcAddress(GetModuleHandle("ntdll.dll"), "NtTerminateProcess");
                                       NTSTATUS status = NtTerminateProcess(hProcess, 0);
                                       if (NT_SUCCESS(status)) {
                                        printf("Process[%lu] killed\n", pi.dwProcessId);
                                        printf("See ya!\n");
                                        SwitchToFiber(fiberMain);
                                       }                                        
                                       printf("NTSTATUS: 0x%08X - Error killing\n", status);                                         
                                    }

                                    // Run a DLL (Local)
                                    else if (mystrcmp(buff, "!ext") == 0) {     
                                    printf("\x1b[92m[-]\x1b[0m Which Extension to Load? (Path to dll)\n");
                                    allocStdin(AllocatedRegion, offsetHandles + 400, stdin);
                                    char* breakBuffer = readAlloc(AllocatedRegion, offsetHandles + 400);
                                    breakBuffer[strcspn(breakBuffer, "\n")] = '\0';
                                    Extensions(breakBuffer);
                                    continue;
                                    }
                                    // Get info from kuser
                                    else if (mystrcmp(buff, "!gsi") == 0) {
                                        getSystemInfo();
                                        continue;
                                    }
                                    // get remote imports
                                    else if (mystrcmp(buff, "!imports") == 0) {
                                        printf("Imports:\n");
                                        for (int i=0; i < countImport; i++) {
                                            printf("%s - %llX\n", imports[i].name, imports[i].address);

                                            // GUI TRACKER
                                            if (isAPI == 1) {
                                            unsigned char tmpImp[256];
                                            snprintf(&tmpImp, 128, "%s\r\n", imports[i].name);
                                            sendOutputToGui(tmpImp);
                                            }
                                            //
                                            }
                                            
                                            printf("Import Count: %lu\n", countImport);

                                        continue;
                                    }
                                    // get signature of the file
                                    else if (mystrcmp(buff, "!sig") == 0) {
                                        //wprintf(L"%ws", imagePath);
                                        getSignature(imagePath);
                                        continue;
                                    }
                                    // cfg check
                                    else if (mystrcmp(buff, "!cfg") == 0) {
                                        cfgCheck(imagePath);
                                        continue;
                                    }

                                    else if (mystrcmp(buff, "!pwr") == 0) {
                                        getCpuPower();
                                        continue;
                                    }

                                    else if (mystrcmp(buff, "!Inject") == 0) {
                                        STARTUPINFO siI = { sizeof(si) };
                                        PROCESS_INFORMATION piI = { 0 };
                                        if (!CreateProcessA("DebuggerInjector.exe", NULL, NULL, NULL, 0, CREATE_NEW_CONSOLE, NULL, NULL, &siI, &piI)) {
                                            printf("Error starting up the Injector make sure its in the debuggers directory\n");
                                            continue;
                                        }
                                        fillPack("Injector", 0, 0);
                                        continue;
                                    }

                                    else if (mystrcmp(buff, "!wor") == 0) {                                            
                                        STARTUPINFO siO = { sizeof(si) };
                                        PROCESS_INFORMATION piO = { 0 };
                                    
                                        writeCon("\x1b[92m[-]\x1b[0m Which path to Load? (Object Directory Ex: \\Device)\n"); 
                                        allocStdin(AllocatedRegion, offsetHandles + 500, stdin);
                                        char* breakBuffer = readAlloc(AllocatedRegion, offsetHandles + 500); 
                                        char finalbuff[100];
                                        snprintf(finalbuff, 99, "cmd.exe /k wor.exe %s & pause", breakBuffer);
                                        breakBuffer[strcspn(breakBuffer, "\n")] = '\0';
                                        if (!CreateProcessA(NULL, finalbuff, NULL, NULL, 0, CREATE_NEW_CONSOLE, NULL, NULL, &siO, &piO)) {
                                            writeCon("Make sure wor.exe is inside of the current Directory, use docs to get it.\n");
                                            continue;
                                        }

                                        fillPack("Walker Object Ranger", 0, 0);
                                        continue;
                                    }

                                    else if (mystrcmp(buff, "!handles") == 0) {
                                        printf("\x1b[92m[-]\x1b[0m Proccess Number? - Enter for current process\n");
                                        offsetHandles = allocStdin(AllocatedRegion, 0, stdin);
                                        BYTE* breakBuffer = readAlloc(AllocatedRegion, 0);
                                        breakBuffer[strcspn(breakBuffer, "\n")] = '\0';
                                        ULONG_PTR value = strtoul(breakBuffer, NULL, 0);
                                        DWORD temp;
                                        if (value == 0) {
                                            temp = pi.dwProcessId;
                                        } else {
                                            temp = value;
                                        }
                                        dumpHandle(temp, NULL);
                                        continue;
                                    }

                                    else if (mystrcmp(buff, "docs") == 0) {
                                        docs();
                                        continue;
                                    }

                                    else if (mystrcmp(buff, "!entry") == 0) {
                                        printf("Entry @ 0x%p\n", peb.Entry);
                                        continue;
                                    }

                                    else if (mystrcmp(buff, "start clip") == 0) {
                                        if (clipRan == 0) {
                                            clipSniper = 1;
                                        } else {
                                            writeCon("Its already started up...\n");
                                        }   
                                        continue;
                                    }

                                    else if (mystrcmp(buff, "!dllcheck") == 0) {
                                    
                                        printf("\x1b[92m[-]\x1b[0m Address to get sections?\n");
                                   
                                        allocStdin(AllocatedRegion, offsetHandles + 600, stdin);

                                        char* breakBuffer = readAlloc(AllocatedRegion, offsetHandles + 600);

                                        breakBuffer[strcspn(breakBuffer, "\n")] = '\0';

                                        void* targetAddress = (void*)strtoull(breakBuffer, NULL, 0);

                                        checkRemoteDLL(hProcess, targetAddress, 100);

                                        if (targetAddress) {
                                            getRemoteImports(hProcess, NULL, 0, targetAddress);
                                        }

                                        continue;
                                    }

                                    else if (mystrcmp(buff, "!vehtable") == 0) {
                                        getVehTable(hProcess, 100);
                                        continue;
                                    }

                                    else if (mystrcmp(buff, "!write") == 0) {

                                        printf("\x1b[92m[!]\x1b[0m Address write data?\n");
                                   
                                        allocStdin(AllocatedRegion, offsetHandles + 700, stdin);

                                        char* breakBuffer = readAlloc(AllocatedRegion, offsetHandles + 700);

                                        breakBuffer[strcspn(breakBuffer, "\n")] = '\0';

                                        // char to void*
                                        void* targetAddress = (void*)strtoull(breakBuffer, NULL, 0);

                                        BYTE bytes2Write[100];
                                        writeCon("what Bytes to write??\n");
                                        fgets(bytes2Write, 99, stdin);

                                        bytes2Write[strcspn(bytes2Write, "\n")] = '\0';

                                        size_t len = mystrlen(bytes2Write);
                                        size_t byteCount = len / 2;

                                        // Convert char to actual bytes so basically combining C 3 into C3 thats why / 2
                                        for (size_t i = 0; i < byteCount; ++i) {
                                            sscanf(&bytes2Write[i * 2], "%2hhx", &bytes2Write[i]);
                                        }

                                        writeMem(hProcess, targetAddress, bytes2Write, byteCount);
                                        continue;
                                    }

                                    else if (mystrcmp(buff, "!dll") == 0) {
                                        listModules();
                                    }

                                    else if (mystrcmp(buff, "!static") == 0) {

                                            printf("Which file to scan?\n");
                                            
                                            char buff[MAX_PATH];  
                                            fgets(buff, sizeof(buff), stdin);
                                            buff[strcspn(buff, "\n")] = '\0';
    
                                            printf("How many bytes to read?\n");
    
                                            char intbuff[100];    
                                            fgets(intbuff, sizeof(intbuff), stdin);

                                            intbuff[strcspn(intbuff, "\n")] = '\0';
                                        
                                            staticDisasm(buff, intbuff);
                                            continue;
                                    }

                                    else if (mystrcmp(buff, "!vendor") == 0) {
                                            getCPUVendor();
                                            continue;
                                    }

                                    else if (mystrcmp(buff, "!teb") == 0) {
                                        // Open a thread handle for ATTACH but universal with START
                                        HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, threadId);
                                        getTEBExtention(hProcess, hThread); // Dumping remote TEB
                                        continue;
                                    }

                                    else if (mystrcmp(buff, "!hooked") == 0) {
                                        for (int i=0; i < counthooked; i++) {                                            
                                        printf("\033[31m[!]\033[0m [Hook detected! at ");
                                        printf("%s ", hooked[i].name);
                                        printf("Function Address: 0x%p]\n", hooked[i].address);

                                        // GUI TRACKER
                                        if (isAPI == 1) {
                                            unsigned char tmphook[256];
                                            snprintf(&tmphook, 128, "%s\r\n", hooked[i].name);
                                            sendOutputToGui(tmphook);
                                        }
                                        //
                                        }
                                        continue;
                                    }

                                    else if (strncmp(buff, "!func", 5) == 0) {
                                        // test    dil, 1
                                        if (atoi(buff+6) != 0) {
                                            unsigned char tmp[4096];
                                            ReadProcessMemory(hProcess, functions[atoi(buff+6)].begin, &tmp, 4096, 0);

                                            readRawAddr(hProcess, functions[atoi(buff+6)].begin, functions[atoi(buff+6)].size, 0, 0);
                                            continue;
                                        }
                                        
                                        // Walking custom filled struct and checking type
                                        for (int i=0; i < funcCount; i++) {

                                            if (functions[i].type == 0x09 || functions[i].type == 0x11) {
                                                printf("<%lu>: Begin: 0x%p\tEnd: 0x%p - Size: %lu\tSEH: __try / __except\n", functions[i].num, functions[i].begin, functions[i].end, functions[i].size);
                                                continue;
                                            }

                                            if (functions[i].type == 0x19) {
                                                printf("<%lu>: Begin: 0x%p\tEnd: 0x%p - Size: %lu\tSEH: __try / __finally\n", functions[i].num, functions[i].begin, functions[i].end, functions[i].size);
                                                continue;
                                            }
                                             
                                            printf("<%lu>: Begin: 0x%p\tEnd: 0x%p - Size: %lu\tType: %02X\n", functions[i].num, (void*)functions[i].begin, (void*)functions[i].end, functions[i].size, functions[i].type);   
                                        
                                        }
                                    continue;
                                    }

                                    else if (mystrcmp(buff, "!disasm") == 0) {

                                        if (!lastFunction.size) {
                                            lastFunction.lastFuncDisasm = 0;
                                            lastFunction.size = 0;
                                        }
                                       
                                        for (int i=0; i < funcCount; i++) {

                                            if (lastFunction.lastFuncDisasm != 0) {
                                                writeCon("Would you like to restore the save point?\n");
                                                
                                                allocStdin(AllocatedRegion, offsetHandles + 1400, stdin);
                                                char* restoreBuff = readAlloc(AllocatedRegion, offsetHandles + 1400);   
                                                zero(restoreBuff, '\n');

                                                if (mystrcmp(restoreBuff, "y") == 0|| mystrcmp(restoreBuff, "Y") == 0) {
                                                writeCon("Restoring save point!\n");
                                                i = lastFunction.lastFuncDisasm;
                                                lastFunction.lastFuncDisasm = 0;
                                                lastFunction.size = 0;
                                                } else {
                                                    lastFunction.lastFuncDisasm = 0;
                                                    lastFunction.size = 0;
                                                    writeCon("Restarting the dissassembler\n");
                                                }
                                            }

                                            printf("<%lu>: Begin: %p\tEnd: %p - Size: %lu\n", functions[i].num, functions[i].begin, functions[i].end, functions[i].size);

                                            readRawAddr(hProcess, functions[i].begin, functions[i].size, i, 0);
                                            
                                            printf("\x1b[92m[+]\x1b[0m Functions called: %lu\n\x1b[92m[?]\x1b[0m[%lu of %lu] <Enter> Move Forward\t<-> Move Back\tg [function #]\t<q> End\n", numOfFunction, functions[i].num, funcCount);

                                            allocStdin(AllocatedRegion, offsetHandles + 1000, stdin);

                                            char* breakBuffer = readAlloc(AllocatedRegion, offsetHandles + 1000);
                                            
                                            zero(breakBuffer, '\n');

                                            if (mystrcmp(breakBuffer, "-") == 0) {
                                                i -= 3;
                                            } else if (mystrcmp(breakBuffer, "q") == 0) {
                                                lastFunction.lastFuncDisasm = i;
                                                lastFunction.size = functions[i].size;
                                                writeCon("Created save point!\n");
                                                break;
                                            } else if (breakBuffer[0] == 'g' && isdigit(breakBuffer[2])) {
                                                char number[6];
                                                for (int j=0; j < mystrlen(breakBuffer) ;j++) {
                                                    if (j > sizeof(number)) break;
                                                    if (breakBuffer[2+j] == 0x00) {
                                                        number[j] = 0x00;
                                                        break;
                                                    }
                                                    number[j] = breakBuffer[2+j];
                                                }

                                                int finalNum = atoi(number);

                                                if (finalNum > funcCount) break;

                                                printf("Fast Travel to function # %lu\n", finalNum);

                                                i = finalNum - 1;
                                                breakBuffer[0] = 00;
                                                continue;

                                            }else continue;
                                        
                                        }

                                    }

                                    // finish cfg graph
                                    else if (mystrcmp(buff, "!excalibur") == 0) {
                                        
                                        for (int i=0; i < funcCount; i++) {

                                            if (functions[i].begin == peb.Entry) {
                                                readRawAddr(hProcess, functions[i].begin, 999, i, 0);
                                            }                                        
                                        }
                                    
                                        continue;
                                    }

                                        else if (mystrcmp(buff, "!save") == 0) {
                                            Save();
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!net") == 0) {
                                            checkFordotNet(hProcess);
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!sub") == 0) {

                                            printf("\x1b[92m[!]\x1b[0m Address to subtract from?\n");
                                   
                                            allocStdin(AllocatedRegion, offsetHandles + 1100, stdin);

                                            char* breakBuffer = readAlloc(AllocatedRegion, offsetHandles + 1100);

                                            breakBuffer[strcspn(breakBuffer, "\n")] = '\0';

                                            LPVOID addr = 0;
                                            if (sscanf(breakBuffer, "%llx", &addr) != 1 || addr == 0) {
                                            printf("Error: invalid address '%s'\n", breakBuffer);
                                            }

                                            void* new = addressMath(addr, 50);

                                            readRawAddr(hProcess, new, 50, 0, 0);
                                            continue;

                                        }

                                        else if (mystrcmp(buff, "!rebuild") == 0) {                     
                                        STARTUPINFO siO = { sizeof(si) };
                                        PROCESS_INFORMATION piO = { 0 };            
                                    
                                        writeCon("\x1b[92m[-]\x1b[0m Which Address to rebuild into a PE?\n");         
                                        char breakBuffer[150];
                                        fgets(breakBuffer, 149, stdin);
                                        breakBuffer[strcspn(breakBuffer, "\n")] = '\0';

                                        writeCon("\x1b[92m[-]\x1b[0m How many bytes to dump? (Run !func to check)\n");
                                        char sizeBuff[150];
                                        fgets(sizeBuff, 149, stdin);
                                        sizeBuff[strcspn(sizeBuff, "\n")] = '\0';

                                        char finalbuff[100];
                                        snprintf(finalbuff, 99, "Kratos.exe %lu %s %s", pi.dwProcessId, breakBuffer, sizeBuff);

                                        if (!CreateProcessA(NULL, finalbuff, NULL, NULL, 0, NULL, NULL, NULL, &siO, &piO)) {
                                            writeCon("Make sure Kratos.exe is inside of the current Directory, use docs to get it.\n");
                                        } else {
                                            printf("PE built [pePhile.exe]\n");
                                        }
                                        continue;
                                        }

                                        else if (mystrcmp(buff, "!dllexp") == 0) {
            
                                            writeCon("Address of modules?\n");
                                            char address[150];
                                            fgets(address, 150, stdin);
                                            address[strcspn(address, "\n")] = '\0';

                                            LPVOID finaladdr = 0;
                                            if (sscanf(address, "%llx", &finaladdr) != 1 || finaladdr == 0) {
                                            writeCon("Input an address\n");
                                            continue;
                                            }

                                            writeCon("Get a func? OR Press enter to dump all exports\n");
                                            char func[150];
                                            fgets(func, 150, stdin);
                                            func[strcspn(func, "\n")] = '\0'; 

                                            for (int i=0; i < countModules; i++) {                          
                                            if (i == 0) continue;
                                            if (modules[i].modAddress != finaladdr) continue;
                                            getRemoteExports(hProcess, modules[i].modAddress, func, 0);
                                            }

                                            continue;

                                        }

                                        else if (mystrcmp(buff, ":wsl") == 0) {
                                            puts("type exit to go back to debugger");
                                            for (int i=0;; i++) {
                                            writeCon("wsl>>");
                                            char buff[256];
                                            fgets(buff, 256, stdin);
                                            buff[strcspn(buff, "\n")] = '\0';

                                            if (mystrcmp(buff, "exit") == 0) {
                                                break;
                                            }

                                            unsigned char wide[256+2+4] = {0};
                                            charToWide(buff, wide);

                                            int (*launch)() = GetProcAddress(LoadLibraryA("wslapi.dll"), "WslLaunch");
                                            void* proc;
                                            launch(L"ubuntu", wide, 0, 0, GetStdHandle(STD_OUTPUT_HANDLE), 0, &proc);

                                            Sleep(500);

                                            }
                                            continue;
                                        }

                                        else if (mystrcmp(buff, ":cmd") == 0) {
                                            puts("type exit to go back to debugger");
                                            for (int i=0;; i++) {
                                            writeCon("shell>>");
                                            char buff[256];
                                            fgets(buff, 256, stdin);

                                           // printf("%s\n", buff);
                                            buff[strcspn(buff, "\n")] = '\0';

                                            if (mystrcmp(buff, "exit") == 0) {
                                                break;
                                            }

                                            system(buff);
                                            }
                                            continue;
                                        }

                                        else if (strncmp(buff, "0x", 2) == 0) {

                                            void* address = strtoull(buff, 0, 0);
                                            for (int i=0; i < countImport; i++) {
                                                if  (imports[i].address == address) {
                                                    printf("\033[31m[+]\033[0m Import: %s\n", imports[i].name);
                                                    break;
                                                }
                                            }

                                            int isInText = 0;
                                            for (int i=0; i < countModules; i++) {
                                                if (modules[i].modAddress == address) { // If its a module base
                                                    wprintf(L"\033[31m[+]\033[0m Module: %ws\n", modules[i].modName);
                                                    break;
                                                }

                                                //Check which .text section it resides in
                                                if (remoteDLLInfo[i].textEnd >= address && remoteDLLInfo[i].textStart <= address) {
                                                    int offset = (unsigned char*)address - remoteDLLInfo[i].textStart;
                                                    wprintf(L"\033[31m[+]\033[0m Module: %ws \033[31m[+]\033[0m RVA: 0x%p\n", remoteDLLInfo[i].dllName, offset);
                                                    isInText = 1;
                                                    break;
                                                }

                                                if (remoteDLLInfo[i].dataEnd >= address && remoteDLLInfo[i].dataStart <= address) {
                                                    int offset = (unsigned char*)address - remoteDLLInfo[i].dataStart;
                                                    wprintf(L"\033[31m[+]\033[0m Module: %ws \033[31m[+]\033[0m RVA: 0x%p\n", remoteDLLInfo[i].dllName, offset);
                                                    break;
                                                }

                                            }

                                            for (int z=0; z < funcCount; z++) {
                                                if (address >= functions[z].begin && address <= functions[z].end) {
                                                    printf("Inside of Function # %lu\n", functions[z].num);
                                                }
                                            }

                                            printf("\033[31m[+]\033[0m DUMP at 0x%p:\n", address);

                                            storeLastDump(0, address, init++, 0);

                                            if (isInText == 1) {
                                                readRawAddr(hProcess, address, 999, 0, 0);
                                                continue;
                                            }

                                            readRawAddr(hProcess, address, 20, 0, 0);

                                            continue;
                                        }

                                        // Check open TCP connections
                                        else if (mystrcmp(buff, "!tcp") == 0) {
                                            checkTcp( pi.dwProcessId);
                                            continue;
                                        }

                                        // Shows extra handle info
                                        else if (mystrcmp(buff, "!handlesEx") == 0) {
                                            dumpHandle(pi.dwProcessId, hProcess);
                                            continue;
                                        }

                                        // else if (mystrcmp(buff, "!convert") == 0) {
                                        //     writeCon("Give endian:\n");
                                        //     char buff[50];
                                        //     fgets(buff, 50, stdin);
                                        //     convertEndian(buff);
                                        // }
                                        
                                        else if (mystrcmp(buff, "!rsrc") == 0) {
                                            writeCon("Path to file?\n");
                                            char rsrcBuff[256];
                                            fgets(rsrcBuff, sizeof(rsrcBuff), stdin);
                                            rsrcBuff[strcspn(rsrcBuff, "\n")] = '\0';
                                            getRsrc(rsrcBuff);
                                            continue;
                                        }

                                        // For me it wont work without the right header
                                        else if (mystrcmp(buff, "!patchPeb") == 0) {
                                            // Patched our PEB
                                            if (patch() == 1) { printf("Please compile with patchPeb.obj\n"); } else { printf("Patched our PEB\n");}
                                        }

                                        else if (mystrcmp(buff, "!packs") == 0) {
                                            int packsActive = 0;
                                            for (int i=0; i < 8; i++) {
                                                void* hMod;
                                                memcpy(&hMod, &((unsigned char*)packs)[i*40 + 32], sizeof(void*));
                                                if (((unsigned char*)packs)[i * 40] == 0) continue;
                                                if (!hMod) {
                                                printf("Pack #%lu:\t%s\tActive\tEXE\n", i, ((char*)packs) + (i*40 + 4));  
                                                } else {
                                                printf("Pack #%lu:\t%s\tActive\thMod:%p\n", i, ((char*)packs) + (i*40 + 4), hMod);                                                           
                                                }
                                                packsActive = 1;                                            
                                            }                                            
                                            if (packsActive != 1) {
                                                printf("No Active Packs...\n");
                                            } 
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!unload") == 0) {
                                            char packName[25];
                                            printf("Which extention to unload?\n");
                                            fgets(&packName, sizeof(packName), stdin);
                                            packName[strcspn(packName, "\n")] = '\0';

                                            for (int i=0; i < 8; i++) {
                                                //if (((unsigned char*)packs)[i * 40 + 32]) continue;
                                                if (((unsigned char*)packs)[i * 40] == 0) continue;
                                                int res = fillPack(packName, 1, 0);                                          
                                            }                                            
  
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!rx") == 0) {
                                            findRX(hProcess, peb.Base);
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!mz") == 0) {
                                            findMZ(hProcess);
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!stubs") == 0) {
                                            ENTRY* res = read(dllMap, "C:\\Windows\\SYSTEM32\\ntdll.dll");
                                            if (res == 0) continue;
                                            listSyscalls(hProcess, res->address);
                                            continue;
                                        }

                                        // else if (mystrcmp(buff, "!inj") == 0) {
                                        //     printf("Path to file?\n");
                                        //     char injBuff[256];
                                        //     fgets(injBuff, sizeof(injBuff), stdin);
                                        //     injBuff[strcspn(injBuff, "\n")] = '\0';
                                        //     inject(hProcess, injBuff);
                                        // }

                                        else if (mystrcmp(buff, "!heap") == 0) {
                                            printf("Heap @ 0x%p\n", peb.heap);
                                            walkHeap(hProcess, peb.heap);
                                            continue;
                                        }

                                        // Give option to rescan
                                        else if (mystrcmp(buff, "!threads") == 0) {
                                            char threadBuff[32];
                                            writeCon("Would you like to dump registers?\n");
                                            fgets(threadBuff, sizeof(threadBuff), stdin);
                                            threadBuff[strcspn(threadBuff, "\n")] = '\0';

                                            int getReg = 0;
                                            if (mystrcmp(threadBuff, "y") == 0 || mystrcmp(threadBuff, "Y") == 0 || mystrcmp(threadBuff, "Yes") == 0 || mystrcmp(threadBuff, "yes") == 0) {
                                                getReg = 1;
                                            }
                                            printThreadInfo(getReg, NOTHREADNUM);
                                            continue;
                                        }
                                        // Breakpoints
                                        else if (mystrcmp(buff, "!bp") == 0 || mystrcmp(buff, "!grid") == 0) {  
                                            HANDLE hFile = CreateFileA("break.dll", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                                            if (!hFile) {
                                                printf("Please place break.dll into working directory...\n");
                                                continue;
                                            }
                                            char path[128];
                                            GetFinalPathNameByHandleA(hFile, path, sizeof(path), 0);

                                            if (breakSet == 0) {
                                            injectBridge(hProcess, path);
                                            Sleep(1000);
                                            fillPack("Debug Handler", 0, NULL);
                                            breakSet = 1;
                                            }

                                            if (mystrcmp(buff, "!grid") == 0) {

                                            FILE* f = fopen("grid.txt", "rb");
                                            if (!f) {
                                                printf("Make sure grid.txt is in current directory\n");
                                                continue;
                                            }
    
                                            fseek(f, 0, SEEK_END);
                                            int size = ftell(f);
                                            fseek(f, 0, SEEK_SET);

                                            unsigned char* inFile = malloc(size);

                                            for (int p=0; p < size; p++) {
                                                inFile[p] = 00;
                                            }

                                            fread(inFile, 1, size, f);

                                            GRID* out = grid(inFile, size);

                                            for (int i=0; i < 10; i++) {

                                                // Use hash map in future to make 0(1)
                                                ENTRY* res = read(map, out[i].name);
                                                if (res == 0) continue;
                                                if (mystrcmp(res->key, out[i].name) == 0 && mystrlen(res->key) >= 5) {
                                                    printf("Setting a BP on 0x%p\n", res->address);
                                                    BreakPoint(hProcess, res->address);
                                                    printf("[%s]\n", out[i].name);
                                                    }

                                                

                                                }

                                                free(inFile);
                                                free(out);
                                                fclose(f);
                                                continue;
                                            }

                                            char bpBuff[32];
                                            writeCon("Which Address to Break At??\n");
                                            fgets(bpBuff, sizeof(bpBuff), stdin);
                                            bpBuff[strcspn(bpBuff, "\n")] = '\0';

                                            // Had to add for correct formating
                                            ULONGLONG addr = 0;
                                            if (sscanf(bpBuff, "%llx", &addr) != 1 || addr == 0) {
                                            printf("Error: invalid address '%s'\n", bpBuff);
                                            continue;
                                            }
                                            
                                            if (!BreakPoint(hProcess, addr)) {
                                                writeCon("Failed to set breakpoint\n");
                                            }
                                            continue;
                                        }
                                        // Swap threads
                                        else if (mystrcmp(buff, "!swap") == 0) {
                                            writeCon("Which Thread number to swap too?\n");
                                            char swapBuff[32];
                                            fgets(swapBuff, sizeof(swapBuff), stdin);
                                            zero(swapBuff, '\n');

                                            int option = atoi(swapBuff);
                                            
                                            void* handle = printThreadInfo(0, option);  // Getting thread id
                                            threadId = (DWORD*)handle;
                                            pi.dwProcessId = (DWORD*)handle;
                                            getThreads(threadId);
                                            writeCon("Swapped thread and dumped registers\n");
                                        }
                                        // assembler and text editor
                                        else if (mystrcmp(buff, "!edit") == 0) {
                                            Editor(hProcess);
                                        }
                                        // Building cfg
                                        else if (mystrcmp(buff, "!jmp") == 0 || mystrcmp(buff, "!hot") == 0) {
                                            
                                            int getHotzones = 0;
                                            if (mystrcmp(buff, "!hot") == 0) {
                                                getHotzones = 1;
                                            }
                                            
                                            int askUserTracker = 0;
                                            typedef struct {
                                                int numOfTimesCalled;
                                                uint64_t address;
                                            } addrTimesCalled;

                                            addrTimesCalled* Times = malloc(addrTracker * sizeof(addrTimesCalled));

                                            for (int j=0; j < addrTracker; j++) {
                                                Times[j].address = 0;
                                                Times[j].numOfTimesCalled = 0;
                                            }

                                            for (int i=0; i < addrTracker; i++) {
 
                                                if (i > 100000) break;  // need to speed it up

                                                int numOfTimesCalled = 0;
                                                for (int s=0; s < addrTracker; s++) {

                                                    if (direction[i].resolved == 0) break;

                                                    if (Times[s].address == direction[i].resolved) {
                                                        //printf("0x%p Tracker: %lu of %lu\n", Times[s].address, s, addrTracker);
                                                        Times[s].numOfTimesCalled++;
                                                        break; 
                                                    }
                                                    if (Times[s].address == 0) {
                                                        Times[s].address = direction[i].resolved;
                                                        break;
                                                    }
                                                }
                                                
                                                if (getHotzones == 0) {
                                                printf("doing\n");
                                                if (direction[i].type == 1) {
                                                printf("[%lu] CALL 0x%p\tRVA: %lu\tTYPE: %lu\n", i, direction[i].addr, direction[i].rva, direction[i].type);
                                                readRawAddr(hProcess, direction[i].addr, 5, 0, 0);
                                                } else if (direction[i].type == 2) {
                                                printf("[%lu] JMP 0x%p\tRVA: %lu\tTYPE: %lu\n", i, direction[i].addr, direction[i].rva, direction[i].type);
                                                readRawAddr(hProcess, direction[i].addr, 5, 0, 0);
                                                } else if (direction[i].type == 3) break;

                                                if (askUserTracker == 10) {
                                                    printf("\n[!]%lu of %lu\n", i, addrTracker);
                                                    int answer = endWalk();
                                                    if (answer == 1) break;
                                                    if (answer == 0) {
                                                        askUserTracker = 0;
                                                        continue;
                                                    }
                                                }
                                            }

                                                askUserTracker++;
                                            }

                                                for (int s=0; s < addrTracker; s++) {
                                                if (Times[s].numOfTimesCalled >= 5) {
                                                    printf("0x%p called %lu times\n", Times[s].address, Times[s].numOfTimesCalled);

                                                }
                                                }
                                                free(Times);
                                                continue;
                                        }
                                        // Set aggresive scanning for things like .data
                                        else if (mystrcmp(buff, "!grr") == 0) {
                                            aggresive ^= 1; // Flip each time
                                            if (aggresive == 0) { writeCon("Aggresive Scanning Off...\n"); }
                                            if (aggresive == 1) { 
                                                writeCon("Aggresive Scanning On...\n");
                                                //PlaySoundA(&starmusic, NULL, SND_MEMORY | SND_ASYNC | SND_SYSTEM);

                                            }

                                        }
                                        
                                        // Stack walk
                                        else if (mystrcmp(buff, "!sw") == 0) {
                                            
                                            void* hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, threadId);
                                            if (hThread == NULL) {
                                                printf("Error: Unable to open thread. %lu\n", mygetlasterror());
                                                return TRUE;
                                            }

                                            SuspendThread(hThread);

                                            CONTEXT stackcon;
                                            stackcon.ContextFlags = CONTEXT_FULL | CONTEXT_AMD64;
                                                
                                            if (!GetThreadContext(hThread, &stackcon)) {
                                                printf("Error getting context %lu\n", mygetlasterror());
                                                continue;
                                            }

                                            ResumeThread(hThread);

                                            stackWalk(hProcess, stackcon.Rsp);
                                        }
                                        
                                        else if (strncmp(buff, "!pointers", 9) == 0) {
                                                        
                                                // cleaned this up
                                                for (int j=0; ; j++) {
                                                    if (point[j].addr == 0) break;
                                                    printf("[%lu] 0x%p - Section: %s\n", j, point[j].addr, point[j].nameOfSection);
                                                    
                                                    int size = (unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start;
                                                    findLea(hProcess, codeRegions->codeBounds[0].start, size, 0, point[j].addr);
                                                    
                                                    if (mystrcmp(point[j].nameOfSection, ".text") == 0 && aggresive == 1) {
                                                        readRawAddr(hProcess, point[j].addr, 25, 0, 0);
                                                    }
                                                            
                                                    if (mystrcmp(point[j].nameOfSection, ".rdata") == 0) {
                                                        unsigned char string[1028];
                                                        ReadProcessMemory(hProcess, point[j].addr, &string, sizeof(string), 0);

                                                        int tmp = atoi(&string);

                                                        if (tmp != 0) {
                                                            printf("Digit: %lu\n", tmp);
                                                            break;
                                                        }

                                                        printf("String: ");
                                                        for (int k=0; ; k++) {
                                                            if (*(byte*)(string + k) == 0x00) break;
                                                            printf("%c", string[k]);
                                                        }
                                                        printf("\n");
                                                    }     
                                                }
                                                        
                                        }
                                        
                                        else if (mystrcmp(buff, "!packed") == 0) {
                                            int size = (unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start;
                                            
                                            int res = findPacked(hProcess, codeRegions->codeBounds[0].start, size);
                                            if (res == 0) {
                                                writeCon("No packed regions found\n");
                                                continue;
                                            }
                                            
                                            
                                            for (int i=0; i < 500; i++) {
                                                if (sus[i].address == 0) break;
                                                printf("found suspicous region at 0x%p\n", sus[i].address);
                                            }

                                            free(sus);
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!rift") == 0) {
                                            writeCon("Which .slp file to dump?\n");
                                            char slpBuff[256];
                                            fgets(slpBuff, sizeof(slpBuff), stdin);
                                            slpBuff[strcspn(slpBuff, "\n")] = '\0';
                                            if (slpBuff[mystrlen(slpBuff) - 3] != 's' || slpBuff[mystrlen(slpBuff) - 2] != 'l' || slpBuff[mystrlen(slpBuff) - 1] != 'p') continue;
                                            slpWalk(slpBuff);
                                        }

                                        else if (mystrcmp(buff, "!reggie") == 0) {
                                            char inBuff[255];
                                            writeCon("[?] Path? (If unsure press Enter)\n");
                                            fgets(inBuff, sizeof(inBuff), stdin);
                                            zero(inBuff, '\n');

                                            DumpReg(inBuff, 0);
                                            continue;
                                        }

                                        else if (strncmp(buff, "!bound", 6) == 0) {

                                            printf("\nTry: !bound <address> | !bound all\n");
                                            char inBuff[32];
                                            for (int i=0; i < 32; i++) {
                                                inBuff[i] = 0x00;
                                            }

                                    
                                            for (int i=0; i < 32; i++) {
                                            if (buff[i] == 0x00) break;
                                                if (buff[i] == 0x20) {
                                                    for (int j=0; ; j++) {
                                                        if (buff[i+1+j] == 00) break;
                                                        inBuff[j] = buff[i+1+j];
                                                    }
                                                }
                                            }

                                            if (inBuff !=0 && mystrcmp(inBuff, "all") == 0) {
                                                getModuleFunctionBoundaries(hProcess, 1, 0);
                                                continue;
                                            }

                                            uint64_t address = 0;
                                            sscanf(inBuff, "%llx", &address);

                                            if (address == 0) {
                                                writeCon("Invalid address\n");
                                                address = 0x01;
                                            }

                                            printf("Address: 0x%p\n", address);

                                            getModuleFunctionBoundaries(hProcess, 1, address);
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!lea") == 0) {
                                            int size = (unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start;
                                            findLea(hProcess, codeRegions->codeBounds[0].start, size, 0, 0);
                                        }

                                        else if (mystrcmp(buff, "!kdump") == 0) {
                                            
                                            writeCon("Which address to read?\n");
                                            char addrBuff[64];
                                            fgets(addrBuff, sizeof(addrBuff), stdin);
                                            addrBuff[strcspn(addrBuff, "\n")] = '\0';

                                            ULONGLONG addr = 0;
                                            if (sscanf(addrBuff, "%llx", &addr) != 1 || addr == 0) {
                                            printf("Error: invalid address '%s'\n", addrBuff);
                                            continue;
                                            }

                                            writeCon("How many bytes to dump?\n");
                                            char numBuff[64];
                                            fgets(numBuff, sizeof(numBuff), stdin);
                                            numBuff[strcspn(numBuff, "\n")] = '\0';

                                            SIZE_T size = atoi(numBuff);

                                            readRawAddr(hProcess, addr, size, 0, pi.dwProcessId);
                                            continue;
                                        }

                                        #define IOCTL_GET_BASE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
                                        else if (mystrcmp(buff, "#kbase") == 0) {
                                            
                                            HANDLE h = CreateFileW(L"\\\\.\\Glyph", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
                                            if (h == INVALID_HANDLE_VALUE) {
                                                printf("Failed to open driver %u\n", mygetlasterror());
                                                continue;
                                            }

                                            uint64_t address = {0};
                                            unsigned long ret = 0;
                                            DeviceIoControl(h, IOCTL_GET_BASE, 0, 0, &address, sizeof(uint64_t), &ret, 0);

                                            printf("0x%llX\n", address);

                                            getEprocOffset();

                                            continue;
                                        }

                                        else if (mystrcmp(buff, "#kdump") == 0) {
                                            
                                            writeCon("Which address to read?\n");
                                            char addrBuff[64];
                                            fgets(addrBuff, sizeof(addrBuff), stdin);
                                            addrBuff[strcspn(addrBuff, "\n")] = '\0';

                                            ULONGLONG addr = 0;
                                            if (sscanf(addrBuff, "%llx", &addr) != 1 || addr == 0) {
                                            printf("Error: invalid address '%s'\n", addrBuff);
                                            continue;
                                            }

                                            writeCon("How many bytes to dump?\n");
                                            char numBuff[64];
                                            fgets(numBuff, sizeof(numBuff), stdin);
                                            numBuff[strcspn(numBuff, "\n")] = '\0';

                                            int size = atoi(numBuff);

                                            KkernelRead(addr, size);
                                        }

                                        else if (mystrcmp(buff, "#kvar") == 0) {

                                            outSection* in = getKernelSections();

                                            for (int i=0; i < 15; i++) {
                                            if (in[i].address == 00) break;
                                            printf("Name: %s\nAddress: 0x%p\nSize: %lu\n+++++++++++++++++++++++++++++++++\n", in[i].name, in[i].address, in[i].size);
                                            }
                                        }

                                        else if (mystrcmp(buff, "#kmod") == 0) {
                                            kernModules();
                                        }

                                        else if (mystrcmp(buff, "!rtext") == 0) {
                                            for (int i=0; i < 500; i++) {
                                                if (remoteDLLInfo[i].address == 0) break;
                                                    printf("[%lu]===========================================\n", i);
                                                    for (int p=0; p < MAX_PATH; p++) {
                                                    wprintf(L"%wc", remoteDLLInfo[i].dllName[p]);
                                                    }
                                                    printf("\n");
                                                    int Size = remoteDLLInfo[i].textEnd - remoteDLLInfo[i].textStart;
                                                    printf("START: %llx\tEND: %llx\tSIZE: %lu\n", remoteDLLInfo[i].textStart, remoteDLLInfo[i].textEnd, Size); 
                                                    printf("===========================================\n");
                                            }
                                        }

                                        else if (mystrcmp(buff, "??") == 0) {
                                            redo:
                                            unsigned long long rand = 00;
                                            unsigned long long rand2 = 00;
                                            int finalNum = 0;

                                            for (int p=0; ; p++) {
                                            _rdrand64_step(&rand);
                                            _rdrand64_step(&rand2);
                                            finalNum = (rand >> 56) << 8 | (rand2 >> 56);
                                            finalNum = finalNum % funcCount;
                                            if ((finalNum) <= funcCount && (finalNum) >= 00) break;
                                            }

                                            readRawAddr(hProcess, functions[finalNum].begin, functions[finalNum].size, finalNum, 0);
                                            printf("Dumped Function # [%lu of %lu]\n", finalNum, funcCount);

                                            printf("[?] Another One?? (Enter for yes) (q to exit)");
                                            char randAsk[16];
                                            fgets(randAsk, 8, stdin);
                                            if (randAsk[0] != 'q') goto redo;
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!diffDisk") == 0) {
                                            diffDiskNtdll(hProcess, modules[1].modAddress);
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!diskSize") == 0) {
                                            getDiskSizeUndocumented();
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!pebscan") == 0) {
                                            int size = (unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start;
                                            scanForPebRead(hProcess, codeRegions->codeBounds[0].start, size);
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!guts") == 0) {

                                            uint64_t addr = 0;
                                            for (int i=0; i < countModules; i++) {
                                                for (int j=0; j < modules[i].exportCount; j++) {
                                                    if (wcscmp(modules[i].export[j].name, "LdrSystemDllInitBlock") == 0) {
                                                        addr = modules[i].export[j].address;
                                                    }
                                                }
                                            }

                                            findLoadersGuts(hProcess, remoteDLLInfo[1].address, 2522104);
                                        }

                                        else if (mystrcmp(buff, "!rel") == 0) {
                                            if (doneScanningForRipRel == 0) {
                                                printf("Scanner not finished yet\n");
                                                continue;
                                            }
                                            riprelcalls(hProcess, codeRegions->codeBounds[0].start, (unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start, 1, 0);

                                            // GUI TRACKER                                            
                                            if (isAPI == 1) {
                                            for (int d=0; ; d++) {
                                            if (exportData[d].timesCalled == 0 || d >= 1000) break;

                                            unsigned char nbuff[258];
                                            snprintf(&nbuff, 128, "%s - %lu\r\n", exportData[d].name, exportData[d].timesCalled);
                                            sendOutputToGui(nbuff);                                      
                                   
                                            for (int a=0; ; a++) { // Printing addr to gui
                                                if (!(exportData[d].addr[a].address)) break;
                                                unsigned char gaddress[32];
                                                snprintf(&gaddress, 32, "0x%p\r\n", exportData[d].addr[a].address);
                                                sendOutputToGui(gaddress);
                                            }
                                            //

                                            }
                                            }
                                        }

                                        else if (strncmp(buff, "!bgrep", 6) == 0) {

                                            if (*(wchar_t*)&(buff[7]) != 0x7830) {
                                                printf("!bgrep <address> <size> <bytes>\n");
                                                continue;
                                            }

                                            unsigned char addr[128];  
                                            int j=0;                                          
                                            for (j=0; j < 32; j++) {
                                                if (buff[j+7] == 0x20 || buff[j+7] == 00) {
                                                    break;
                                                }
                                                addr[j] = buff[j+7];
                                            }

                                            if (j != 18) {
                                                printf("Invalid address\n");
                                                continue;
                                            }
                                            
                                            addr[j] = 00;
                                            void* targetAddress = (void*)strtoull(addr, NULL, 0);

                                            unsigned char size[64];
                                            int p;
                                            j+=8;
                                            for (p=0; p < 10; p++) {
                                                if (buff[j+p] == 00 || buff[j+p] == 0x20) {
                                                    size[p] = 00;
                                                    break;
                                                }
                                                size[p] = buff[j+p];
                                            }
                                            int asize = atoi(size);

                                            
                                            char bytes2Write[100];
                                            for (int i=0; i < 50; i++) {
                                                bytes2Write[i] = buff[j+i+p+1];
                                                if (buff[j+i+p+1] == 00) break;
                                            }
                                
                                            size_t len = mystrlen(bytes2Write);
                                            size_t byteCount = len / 2;

                                            int spacecount = 1;
                                            unsigned char abytes[100];
                                            for (size_t i = 0; i < 50; i+=2) {
                                            if (bytes2Write[i] == 00) break;
                                            if (bytes2Write[i] == 0x20) {
                                                spacecount++;
                                                i+=1;
                                            } 
                                            
                                            sscanf(&bytes2Write[i], "%02X", &abytes[spacecount]);
                                            }

                                            printf("Bytes: ");
                                            for (int i=0; i < spacecount; i++) {
                                                printf("%02X ", *(abytes+i+1));
                                            }
                                            printf("\n");

                                            if (asize >= 1000000000) {
                                                printf("Max Size hit\n");
                                                continue;
                                            }

                                            bgrep(hProcess, targetAddress, asize, (abytes+1), spacecount);
                                            continue;
                                        }

                                        else if (strncmp(buff, "!dump -last", 11) == 0) {
                                            if (mystrlen(buff) >= 13) {
                                                int num = atoi(buff + 12);
                                                if (num > 128) continue;
                                                storeLastDump(hProcess, 0,1,num);
                                                continue;                                            
                                            }

                                            storeLastDump(0, 0, 1, 999);
                                        }

                                        else if (mystrcmp(buff, "!hook") == 0) {
                                            hookApi(hProcess, "GetProcAddress");
                                        }

                                        else if (mystrcmp(buff, "!tls") == 0) {

                                            for (int i=0; i < 255; i++) {
                                            if (thread[i].state == 999) break;
                                            printf("+++++++++++++++++++++++++++++++++++++\n");
                                            void* res = DllsWereLoaded(hProcess, thread[i].address, i);
                                            if (res == 2) break;
                                            printf("Thread ID: %lu\n", thread[i].address);
                                            printf("+++++++++++++++++++++++++++++++++++++\n\n");
                                            }
                                            // if (tlsLoaderInternal(1) != 0) {
                                            //     printf("Extentions have been loaded\n");
                                            // }
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!windows") == 0) {
                                            enumWindows(pi.dwProcessId);
                                        }

                                        else if (strncmp(buff, "!fuzz", 5) == 0) {
                                            int num = atoi(buff + 6);
                                            if (!num) {
                                                printf("Usage: !fuzz <Times to fuzz>\n");
                                                continue;
                                            }
                                            fuzzz = 1;
                                            for (int i=0; i < num; i++) {
                                            enumWindows(pi.dwProcessId);
                                            }
                                            fuzzz = 0;
                                            for (int i=0; i < 100; i++) {
                                                buff[i] == 00;
                                            }
                                            continue;
                                        }
                                        
                                        // DBG GUI STREAM
                                        else if (mystrcmp(buff, "!stream") == 0) {
                                            sendOutputToGui("testing... testing... 123...\r\n");                                
                                        }

                                        // Multi-Session handling
                                        else if (mystrcmp(buff, "!ms start") == 0) {
                                            printf("Which process to attach to?\n");

                                            unsigned char msBuff[128];
                                            fgets(&msBuff, 128, stdin);
                                            zero(msBuff, '\n');                                            

                                            ControlMotherShip("start", "fiberdebug.exe", msBuff);
                                            printf("MotherShip started\nYou can control sessions with !ms\n");
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!ms") == 0) {
                                            printf("Which Session? (Enter to List Sessions)\n");
                                            unsigned char sessionBuff[128];
                                            fgets(sessionBuff, 128, stdin);
                                            zero(sessionBuff, '\n');

                                            if (sessionBuff[0] == 00) {
                                            printf("[!] Active Sessions\n");
                                            ControlMotherShip("-list", "fiberdebug.exe", NULL);
                                            continue;
                                            }

                                            printf("What Command?\n");
                                            unsigned char cmdBuff[128];
                                            fgets(cmdBuff, 128, stdin);
                                            zero(cmdBuff, '\n');

                                            ControlMotherShip(cmdBuff, "fiberdebug.exe", sessionBuff);

                                            printf("\nCommand sent to [%s]\n", sessionBuff);
                                        }

                                        else if (mystrcmp(buff, "!ms last") == 0) {

                                            int num = listProcesses(0, 1);
                                            listProcesses(num, 1);
                                            for (int i=0; i < 20; i++) {
                                                if (lastproc[i].name[0] == 00) break;
                                                unsigned char narrow[128];
                                                wideToChar(lastproc[i].name, &narrow, wideLen(lastproc[i].name));
                                                ControlMotherShip("start", "fiberdebug.exe", narrow);
                                                printf("Initialized [%s]\n", narrow);

                                            }

                                        }
                                        
                                        // End of Multi-Session handling

                                        else if (mystrcmp(buff, "!sonify") == 0) {
                                            unsigned char* musicbuff = malloc((unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start);
                                            ReadProcessMemory(hProcess, codeRegions->codeBounds[0].start, musicbuff, (unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start, 0);
                                            makeMusic(musicbuff, (unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start);
                                            free(musicbuff);
                                        }

                                        else if (mystrcmp(buff, "!duo") == 0) {
                                            DynamicDuo();
                                        }

                                        else if (strncmp(buff, "!patch", 6) == 0) {

                                            // cancel on no address
                                            if (buff[8] == 00) {
                                            printf("Usage: !patch 0x<address>\n");                                         
                                            continue;
                                            }

                                            unsigned char addrBuff[32];
                                            unsigned long long addr = 0;
                                            for (int i=0; i < 16; i+=2) {
                                                addrBuff[i] = buff[9+i];

                                                unsigned int nib = buff[9+i];
                                                unsigned int nib2  = buff[9+i+1];

                                                if (nib >= '0' && nib <= '9') {
                                                    nib = nib - '0';
                                                } else if (nib >= 'A' && nib <= 'F') {
                                                    nib = nib - 'A' + 10;
                                                } else {
                                                    nib = nib - 'a' + 10;
                                                }

                                                if (nib2 >= '0' && nib2 <= '9') {
                                                    nib2 = nib2 - '0';
                                                } else if (nib2 >= 'A' && nib2 <= 'F') {
                                                    nib2 = nib2 - 'A' + 10;
                                                } else {
                                                    nib2 = nib2 - 'a' + 10;
                                                }

                                                unsigned char byte = (nib << 4 | nib2);
                                                addr = (addr << 8) | byte;
                                                
                                            }

                                            printf("%p\n", addr);
                                            if (!addr) continue;                                            
                                            Patcher(hProcess, addr, 128);
                                        }

                                        else if (mystrcmp(buff, "!1850") == 0) {
                                            oneeightfifty(hProcess, thread[0].address);
                                            continue;
                                        }

                                        else if (mystrcmp(buff, "!slots") == 0) {
                                            for (int i=0; i < 255; i++) {
                                            if (thread[i].state == 999) break;
                                            printf("+++++++++++++++++++++++++++++++++++++\n");
                                            tlsSlots(hProcess, thread[i].address);
                                            printf("Thread ID: %lu\n", thread[i].address);
                                            printf("+++++++++++++++++++++++++++++++++++++\n\n");
                                            }
                                
                                            continue;
                                        }

                                        else if (strncmp(buff, "!print", 6) == 0) {
                                            
                                            // cancel on no address
                                            if (buff[8] == 00) {
                                            printf("Usage: !steal 0x<address>\n");                                         
                                            continue;
                                            }

                                            unsigned char addrBuff[32];
                                            unsigned long long addr = 0;
                                            for (int i=0; i < 16; i+=2) {
                                                addrBuff[i] = buff[9+i];

                                                unsigned int nib = buff[9+i];
                                                unsigned int nib2  = buff[9+i+1];

                                                if (nib >= '0' && nib <= '9') {
                                                    nib = nib - '0';
                                                } else if (nib >= 'A' && nib <= 'F') {
                                                    nib = nib - 'A' + 10;
                                                } else {
                                                    nib = nib - 'a' + 10;
                                                }

                                                if (nib2 >= '0' && nib2 <= '9') {
                                                    nib2 = nib2 - '0';
                                                } else if (nib2 >= 'A' && nib2 <= 'F') {
                                                    nib2 = nib2 - 'A' + 10;
                                                } else {
                                                    nib2 = nib2 - 'a' + 10;
                                                }

                                                unsigned char byte = (nib << 4 | nib2);
                                                addr = (addr << 8) | byte;
                                                
                                            }

                                            if (!addr) continue; 

                                            int num = atoi(buff+25);
                                            if (!num) continue;

                                            stealCode(hProcess, addr, num);

                                            for (int i=0; i < 64; i++) {
                                            buff[i] = 00;
                                            }
                                            continue;
                                        }

                                        else if (strcmp(buff, "!lastsyscall") == 0) {
                                            for (int i=0; i < 255; i++) {
                                            if (thread[i].state == 999) break;
                                            printf("+++++++++++++++++++++++++++++++++++++\n");
                                            getLastSyscall(thread[i].address);
                                            printf("Thread ID: %lu\n", thread[i].address);
                                            printf("+++++++++++++++++++++++++++++++++++++\n\n");
                                            }
                                            continue;
                                        }

                                        else if (strcmp(buff, "!tick") == 0) {
                                            tickCount(hProcess);
                                            continue;
                                        }

                                        else if (strcmp(buff, "!ask") == 0) {
                                            chat();
                                            continue;
                                        }

                                        else if (strncmp(buff, "!email", 6) == 0) {
                                            
                                            unsigned char inbuff[0x8000];
                                            fgets(&inbuff, sizeof(inbuff), stdin);

                                            inbuff[strlen(inbuff) - 1] = 00;
                                            buff[strlen(buff)] = 00;
                                            buff[strlen(buff)+1] = 00;


                                            emailResults(buff+7, inbuff, 0xF2FF);
                                            continue;
                                        }

                                        else if (strncmp(buff, "!dref", 5) == 0) {

                                        unsigned char addr[128];  
                                        int j=0;                                          
                                        for (j=0; j < 32; j++) {
                                            if (buff[j+6] == 0x20 || buff[j+6] == 00) {
                                                break;
                                            }
                                            addr[j] = buff[j+6];
                                            // printf("byte: %c\n", addr[j]);
                                        }

                                        if (j != 18) {
                                            printf("Invalid address\n");
                                            continue;
                                        }
                                            
                                        addr[j] = 00;
                                        void* targetAddress = (void*)strtoull(addr, NULL, 0);

                                        printf("Searching For data references: %p\n", targetAddress);
                                        int size = (unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start;
                                        findLea(hProcess, codeRegions->codeBounds[0].start, size, 0, targetAddress);
                                        }

                                        else if (strncmp(buff, "!gpu", 4) == 0) {
                                            getGPUInfo();
                                            continue;
                                        }

                                        else if (strncmp(buff, "!netdata", 8) == 0) {
                                            netData(hProcess);
                                            continue;
                                        }

                                        else if (strncmp(buff, "/gestures", 9) == 0) {
                                        
                                        if (trackThread == 0) {
                                        trackThread = CreateThread(0, 0, TrackPadTracker, 0, 0, 0);
                                        } else {
                                        printf("Already started\n");
                                        }

                                        }

                                        else if (strncmp(buff, "!bioctl", 7) == 0) {
                                            bruteForceIOCTL(buff+8);
                                        }

                                        else if (strncmp(buff, "!mem", 4) == 0) {
                                            getmemregions(codeRegions->codeBounds[0].start, (unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start);
                                        }

                                        else if (strncmp(buff, "!xref", 5) == 0) {
                                            unsigned long long addr = 0;
                                            for (int i=0; i < 16; i+=2) {

                                                unsigned int nib = buff[8+i];
                                                unsigned int nib2  = buff[8+i+1];

                                                if (nib >= '0' && nib <= '9') {
                                                    nib = nib - '0';
                                                } else if (nib >= 'A' && nib <= 'F') {
                                                    nib = nib - 'A' + 10;
                                                } else {
                                                    nib = nib - 'a' + 10;
                                                }

                                                if (nib2 >= '0' && nib2 <= '9') {
                                                    nib2 = nib2 - '0';
                                                } else if (nib2 >= 'A' && nib2 <= 'F') {
                                                    nib2 = nib2 - 'A' + 10;
                                                } else {
                                                    nib2 = nib2 - 'a' + 10;
                                                }

                                                unsigned char byte = (nib << 4 | nib2);
                                                addr = (addr << 8) | byte;
                                                
                                            }

                                            printf("%p\n", addr);
                                            if (!addr) continue;  
                                            riprelcalls(hProcess, codeRegions->codeBounds[0].start, (unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start, 0, addr);
                                            normalCalls(hProcess, codeRegions->codeBounds[0].start, (unsigned char*)codeRegions->codeBounds[0].end - codeRegions->codeBounds[0].start, addr);
                                            continue;
                                        }

                                        else {

                                            DumpStruct(hProcess, buff);
                                            
                                            if (checkForRva(buff) == 0) continue;

                                            ENTRY* res = read(dllMap, buff);    // Check for dll string
                                            if (res != 0) {
                                                getRemoteExports(hProcess, res->address, "", 0);
                                                continue;
                                            }

                                            if (cmdCheckForImportString(hProcess, buff, map) != 0) continue; // check for import string

                                            int foundExp = 0;
                                            for (int i=0; i < countModules; i++) {  // checking for export string last
                                                for (int j=0; j < modules[i].exportCount; j++) { 
                                                if (mystrcmp(buff, modules[i].export[j].name) == 0) {
                                                    readRawAddr(hProcess, modules[i].export[j].address, 999, 0, 0);
                                                    foundExp = 1;
                                                    break;
                                                }
                                                }
                                            }

                                            if (foundExp != 0) continue;

                                            unsigned long long backwards = charToAddress(buff);
                                            if (backwards != 0) {                                                
                                                readRawAddr(hProcess, _byteswap_uint64(backwards), 999, 0, 0);
                                                continue;
                                            }

                                            checkMatch(buff);   // guesser
                                        }
                                    
                                    } else {
                                         printf("run -help- to see the help menu.\n");
                                        }                         
                                    
                                    }                  
                                }   
           

                                return TRUE;
}

// Run as admin to set SeDebugPriv
int setPriv() {
    HANDLE hToken; 
    OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken);

    LUID luid;
    LookupPrivilegeValue(NULL, SE_DEBUG_NAME, &luid);

    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);

    if (mygetlasterror() == ERROR_SUCCESS) {
    fillPack("God Mode - SE Debug", 0, 0);
    printf("Running in god mode %lu\n", mygetlasterror());
    }

    return 0;

}
int slpWalkDisk(char* path) {
    FILE* f = fopen(path, "rb");
    fseek(f, 0, SEEK_END);
    int size = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char* slp = malloc(size);
    fread(slp, 1, size, f);

    int i = 0;
    int importCount = 0;
    puts("Import List:\n");
    while (1) {
        Imports* import = slp + (i * sizeof(Imports));
        if (import->name[0] == 'C' && import->name[1] == NULL ) break;                  // Break on found Module
        printf("%s\n", import->name);
        i++;
        importCount++;
    }
    
    //importCount -= 1;           // Go back one before Module was found with '.'
    int ModuleOffset = importCount * sizeof(Imports);
    int j = 0;
    puts("\nModules:");
    while (1) {
        Dlls* module = slp + ModuleOffset + j * sizeof(Dlls);

        if (module->modName[0] != 'C') break;

        wprintf(L"%ws\n", module->modName);
        j++;
    }

    for (int s=0; s < 500; s++) {       // Increase 

        function* functions = slp + ModuleOffset + j * sizeof(Dlls) + s * sizeof(function);

        printf("%lu Begin: %p\t End: %p\tType: %02X\n", s, functions->begin, functions->end, functions->type);

        for (int i=0; i < 80; i++) {
        if (!functions->op[i].address) break;
        printf("%s\n", functions->op[i].asm);
        }

    }
    return 0;
}
int checkForSlp(char* path) {
    int size = mystrlen(path);
    if (path[size - 3] != 's') return 0;
    if (path[size - 2] != 'l') return 0;
    
    slpWalkDisk(path);
    getchar();
    return 1;
}
int checkForDll(wchar_t* path) {
    int size = wcslen(path);

    if (path[size - 3] != 'd') return 0;
    if (path[size - 2] != 'l') return 0;
    if (path[size - 1] != 'l') return 0;

    writeCon("[IMPORTS]:\n");
    dllImports(path);
    writeCon("[EXPORTS]:\n");
    dllExports(path);
    getchar();
    return 1;
}
int checkForLnk(wchar_t* path) {
    int size = wcslen(path);

    if (path[size - 3] != 'l') return 0;
    if (path[size - 2] != 'n') return 0;
    if (path[size - 1] != 'k') return 0;

    checkLnk(path);

    getchar();
    return 1;
}
int checkCommandLineForScript() {
    
    void* Inhandle = mystdhandleIN(1);
    DWORD type = GetFileType(Inhandle);
    if (type != FILE_TYPE_PIPE) return 0;

    QueryPerformanceFrequency(&fq);
    QueryPerformanceCounter(&co);

    ReadFile(Inhandle, &stdinIn, 256, 0, 0);

    for (int i=0; i < 256; i++) {
        if (stdinIn[i] == 0x0D) {
            stdinIn[i] = 00;
            stdinIn[i+1] = 00;
            break;
        }
    }

    doScripting = 1;
    return 1;
}

int wmain(int argc, wchar_t* argv[]) {

    if (checkCommandLineForScript() == 1) {
        writeCon("Running script\n");
    }

    if (argc < 2) {
        writeCon("\033[35mGlyph - Remote debugger engine by Sleepy\033[0m\n");
        logo();
        writeCon("\x1b[92mUsage:\x1b[0m\n-c <Remote process name> ex. Notepad.exe (ATTACH)\n<path to executable> ex. C:\\Windows\\System32\\notepad.exe start(START)\n");
        writeCon("-l (LIST)\n");
        writeCon("-open <Path>\n");
        writeCon("-b <path> (Entry break)\n");

        writeCon("\n\x1b[92mDLL parsing:\x1b[0m\n-DLL <path to DLL> -imports\n-DLL <path to DLL> -exports\n");

        writeCon("\n\x1b[92mELF parsing:\x1b[0m\n-ELF <path to .so>\n");

        writeCon("run with -help for more help\n");

        return 0;
    }

    char cArg[MAX_PATH];
    wideToChar(argv[1], &cArg, wideLen(argv[1]));
    int res = checkForSlp(cArg);
    if (res == 1) return 0;

    int dllres = checkForDll(argv[1]);
    if (dllres == 1) return 0;

    int lnkres = checkForLnk(argv[1]);
    if (lnkres == 1) return 0;

    // Initialize Capstone
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        writeCon("Failed to initialize Capstone\n");
        return -1;
    }

    for (int i=0; i < 500; i++) {
        remoteDLLInfo[i].address = 00000000;
        remoteDLLInfo->textStart = 00000000;
        remoteDLLInfo->textEnd = 00000000;
    }

    unsigned char mem[320]; // 29 * 8
    packs = (EnabledPacks*)mem;
    for (int i=0; i < 8; i++) { // 8 * 4 = 32
        ((unsigned char*)packs)[i * 40] = 0;
        ((unsigned char*)packs)[i * 40 + 4] = 0;
        ((unsigned char*)packs)[i * 40 + 29] = 00000000;
    }

    if (!IsDebuggerPresent) {
        writeCon("No debugging the debugger\n");
        return 0;
    }

    setPriv();

    fiberMain = ConvertThreadToFiber(NULL); 
    LPVOID debugFiber = CreateFiber(0, debug, argv[1]);

    if (wcscmp(argv[1], L"-l") == 0) {
        listProcesses(0, 0);
        return 0;
    }

    if (wcscmp(argv[1], L"-help") == 0) {
        logo();
        writeCon("\x1b[92mUsage:\x1b[0m\n[+] -c <Remote process name> ex. Notepad.exe (ATTACH)\n[+] <path to executable> ex. C:\\Windows\\System32\\notepad.exe (START)\n");
        writeCon("[+] -l (LIST)\n");
        writeCon("[+] -open <Path> (optional: -open <Path> -suspended)(start a process)\n");
        writeCon("[+] -c <ProcName> -b (CC Breakpoint, must install a handler)\n");

        writeCon("\n\x1b[92mDLL parsing:\x1b[0m\n[+]-DLL <path to DLL> -imports\n[+] -DLL <path to DLL> -exports\n");

        writeCon("\n\x1b[92mELF parsing:\x1b[0m\n[+] -ELF <path to .so>\n");

        writeCon("\x1b[92mAttached features:\x1b[0m\n");
        printHelp();

        return 0;
    }

    if (wcscmp(argv[1], L"-s") == 0) {

        writeCon("File scanner - From the Glyph engine\n");

        writeCon("Which file to scan?\n");                                          
                                        
        char buff[MAX_PATH];                                              
        fgets(buff, sizeof(buff), stdin);                                            
        buff[strcspn(buff, "\n")] = '\0';    
                                            
        writeCon("How many bytes to read?\n");
                                                
        char intbuff[100];                                                
        fgets(intbuff, sizeof(intbuff), stdin);    
        intbuff[strcspn(intbuff, "\n")] = '\0';
                                                                            
        staticDisasm(buff, intbuff);

        return 0;

    }

    if (wcscmp(argv[1], L"-b") == 0) {
        if (argc < 3) return 0;
        writeCon("Breaking at the Entry\n");
        int procId = BREAKENTRY(argv[2]);
        printf("\n\x1b[92mProcess has been neutered reconnect at [PID: %lu]\x1b[0m\n", procId);
        Sleep(1000);
        return 0;
    }

    if (wcscmp(argv[1], L"-open") == 0) {

        if (argc < 3) return 0;

        STARTUPINFO si = { sizeof(si) };
        PROCESS_INFORMATION pi = { 0 };
        if (!CreateProcessW(argv[2], NULL, NULL, NULL, 0, 0, NULL, NULL, &si, &pi)) {
            printf("Error creating process %lu\n", mygetlasterror());
            return 1;
        } else {
            printf("Process created!, -c <ProcName> to connect");
            return 0;
        }
    }
    
    // if (wcscmp(argv[1], L"-ELF") == 0) {
    //     if (argc < 3) {
    //         writeCon("Path to .so file\n");
    //     }
    //     elfWalk(argv[2]);
    //     return 0;
    // }

    // sus
    if (argc > 2) {
        
        secondParam = argv[2];

        if (argc > 3) {
            if (wcscmp(argv[3], L"-api") == 0) {
                printf("API mode set...\n");
                isAPI = 1;
            }
        }

        // DLL stuff
        if (wcscmp(argv[1], L"-DLL") == 0) {

        if (argc < 4) {
            writeCon("-DLL <path to DLL> -imports\n-DLL <path to DLL> -exports\n");
            return 0;
        }

        dllChoice = argv[3];
        wprintf(L"%ws\n", dllChoice);

        
        if (wcscmp(dllChoice, L"-imports") == 0) {
        dllImports(secondParam);
        return 0;
        }

        else if (wcscmp(dllChoice, L"-exports") == 0) {
        dllExports(secondParam);
        return 0;
        }
        

        return 0;
    }


        if (argc > 3) {
            if (wcscmp(argv[3], L"-h") == 0) {
            wideToChar(argv[4], hookfuncname, 128);
            doHook = 1;
            }
        }

    }

    SwitchToFiber(debugFiber);
    DeleteFiber(debugFiber); 

    return 0;
}
