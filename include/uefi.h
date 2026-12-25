/* Copyright (c) 2026 KSLengYu
 * SPDX-License-Identifier: BSD-2-Clause */

#ifndef OCSEC_UEFI_H
#define OCSEC_UEFI_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define EFIAPI __attribute__((ms_abi))

typedef uint8_t  BOOLEAN;
typedef int64_t  INTN;
typedef uint64_t UINTN;
typedef int8_t   INT8;
typedef uint8_t  UINT8;
typedef int16_t  INT16;
typedef uint16_t UINT16;
typedef int32_t  INT32;
typedef uint32_t UINT32;
typedef int64_t  INT64;
typedef uint64_t UINT64;
typedef uint16_t CHAR16;
typedef void     VOID;
typedef UINTN    EFI_STATUS;
typedef VOID    *EFI_HANDLE;
typedef VOID    *EFI_EVENT;
typedef UINT64   EFI_LBA;
typedef UINTN    EFI_TPL;
typedef UINT64   EFI_PHYSICAL_ADDRESS;
typedef UINT64   EFI_VIRTUAL_ADDRESS;

#ifndef NULL
#define NULL ((VOID *)0)
#endif

#define IN
#define OUT
#define OPTIONAL
#define CONST const

#define EFI_ERROR_MASK          0x8000000000000000ULL
#define EFI_ERROR(s)            (((INTN)(s)) < 0)
#define EFI_SUCCESS             0ULL
#define EFI_INVALID_PARAMETER   (EFI_ERROR_MASK | 2ULL)
#define EFI_UNSUPPORTED         (EFI_ERROR_MASK | 3ULL)
#define EFI_BUFFER_TOO_SMALL    (EFI_ERROR_MASK | 5ULL)
#define EFI_NOT_READY           (EFI_ERROR_MASK | 6ULL)
#define EFI_DEVICE_ERROR        (EFI_ERROR_MASK | 7ULL)
#define EFI_OUT_OF_RESOURCES    (EFI_ERROR_MASK | 9ULL)
#define EFI_NOT_FOUND           (EFI_ERROR_MASK | 14ULL)
#define EFI_TIMEOUT             (EFI_ERROR_MASK | 18ULL)

#define EFI_OPEN_PROTOCOL_BY_HANDLE_PROTOCOL  0x00000001U

#define EFI_VARIABLE_NON_VOLATILE                           0x00000001U
#define EFI_VARIABLE_BOOTSERVICE_ACCESS                     0x00000002U
#define EFI_VARIABLE_RUNTIME_ACCESS                         0x00000004U
#define EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS  0x00000020U
#define EFI_VARIABLE_APPEND_WRITE                           0x00000040U

#define EFI_GLOBAL_VARIABLE_GUID \
    { 0x8be4df61, 0x93ca, 0x11d2, { 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c } }

#define EFI_IMAGE_SECURITY_DATABASE_GUID \
    { 0xd719b2cb, 0x3d3a, 0x4596, { 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f } }

#define SCAN_NULL       0x0000
#define SCAN_UP         0x0001
#define SCAN_DOWN       0x0002
#define SCAN_ESC        0x0017

typedef struct {
    UINT32 Data1;
    UINT16 Data2;
    UINT16 Data3;
    UINT8  Data4[8];
} EFI_GUID;

typedef struct {
    UINT64 Signature;
    UINT32 Revision;
    UINT32 HeaderSize;
    UINT32 CRC32;
    UINT32 Reserved;
} EFI_TABLE_HEADER;

typedef struct {
    UINT16 ScanCode;
    CHAR16 UnicodeChar;
} EFI_INPUT_KEY;

typedef struct _EFI_SIMPLE_TEXT_INPUT_PROTOCOL EFI_SIMPLE_TEXT_INPUT_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_INPUT_RESET)(EFI_SIMPLE_TEXT_INPUT_PROTOCOL *This, BOOLEAN ExtendedVerification);
typedef EFI_STATUS (EFIAPI *EFI_INPUT_READ_KEY)(EFI_SIMPLE_TEXT_INPUT_PROTOCOL *This, EFI_INPUT_KEY *Key);

struct _EFI_SIMPLE_TEXT_INPUT_PROTOCOL {
    EFI_INPUT_RESET    Reset;
    EFI_INPUT_READ_KEY ReadKeyStroke;
    EFI_EVENT          WaitForKey;
};

#define EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL_GUID \
    { 0xdd9e7534, 0x7762, 0x4698, { 0x8c, 0x14, 0xf5, 0x85, 0x17, 0xa6, 0x25, 0xaa } }

#define EFI_SHIFT_STATE_VALID       0x80000000U
#define EFI_RIGHT_CONTROL_PRESSED   0x00000004U
#define EFI_LEFT_CONTROL_PRESSED    0x00000008U

typedef struct {
    UINT32 KeyShiftState;
    UINT8  KeyToggleState;
} EFI_KEY_STATE;

typedef struct {
    EFI_INPUT_KEY Key;
    EFI_KEY_STATE KeyState;
} EFI_KEY_DATA;

typedef struct _EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_INPUT_RESET_EX)(EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *This, BOOLEAN ExtendedVerification);
typedef EFI_STATUS (EFIAPI *EFI_INPUT_READ_KEY_EX)(EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *This, EFI_KEY_DATA *KeyData);

struct _EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL {
    EFI_INPUT_RESET_EX     Reset;
    EFI_INPUT_READ_KEY_EX  ReadKeyStrokeEx;
    EFI_EVENT              WaitForKeyEx;
    VOID                  *SetState;
    VOID                  *RegisterKeyNotify;
    VOID                  *UnregisterKeyNotify;
};

typedef struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_TEXT_RESET)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, BOOLEAN ExtendedVerification);
typedef EFI_STATUS (EFIAPI *EFI_TEXT_STRING)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, CHAR16 *String);
typedef EFI_STATUS (EFIAPI *EFI_TEXT_TEST_STRING)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, CHAR16 *String);
typedef EFI_STATUS (EFIAPI *EFI_TEXT_QUERY_MODE)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, UINTN ModeNumber, UINTN *Columns, UINTN *Rows);
typedef EFI_STATUS (EFIAPI *EFI_TEXT_SET_MODE)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, UINTN ModeNumber);
typedef EFI_STATUS (EFIAPI *EFI_TEXT_SET_ATTRIBUTE)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, UINTN Attribute);
typedef EFI_STATUS (EFIAPI *EFI_TEXT_CLEAR_SCREEN)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This);
typedef EFI_STATUS (EFIAPI *EFI_TEXT_SET_CURSOR_POSITION)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, UINTN Column, UINTN Row);
typedef EFI_STATUS (EFIAPI *EFI_TEXT_ENABLE_CURSOR)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, BOOLEAN Visible);

struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL {
    EFI_TEXT_RESET               Reset;
    EFI_TEXT_STRING              OutputString;
    EFI_TEXT_TEST_STRING         TestString;
    EFI_TEXT_QUERY_MODE          QueryMode;
    EFI_TEXT_SET_MODE            SetMode;
    EFI_TEXT_SET_ATTRIBUTE       SetAttribute;
    EFI_TEXT_CLEAR_SCREEN        ClearScreen;
    EFI_TEXT_SET_CURSOR_POSITION SetCursorPosition;
    EFI_TEXT_ENABLE_CURSOR       EnableCursor;
    VOID                        *Mode;
};

typedef enum {
    AllocateAnyPages,
    AllocateMaxAddress,
    AllocateAddress,
    MaxAllocateType
} EFI_ALLOCATE_TYPE;

typedef enum {
    EfiReservedMemoryType,
    EfiLoaderCode,
    EfiLoaderData,
    EfiBootServicesCode,
    EfiBootServicesData,
    EfiRuntimeServicesCode,
    EfiRuntimeServicesData,
    EfiConventionalMemory,
    EfiUnusableMemory,
    EfiACPIReclaimMemory,
    EfiACPIMemoryNVS,
    EfiMemoryMappedIO,
    EfiMemoryMappedIOPortSpace,
    EfiPalCode,
    EfiPersistentMemory,
    EfiMaxMemoryType
} EFI_MEMORY_TYPE;

typedef enum {
    AllHandles,
    ByRegisterNotify,
    ByProtocol
} EFI_LOCATE_SEARCH_TYPE;

typedef enum {
    EfiResetCold,
    EfiResetWarm,
    EfiResetShutdown,
    EfiResetPlatformSpecific
} EFI_RESET_TYPE;

typedef struct {
    EFI_GUID VendorGuid;
    VOID    *VendorTable;
} EFI_CONFIGURATION_TABLE;

typedef VOID (EFIAPI *EFI_RESET_SYSTEM)(
    EFI_RESET_TYPE ResetType,
    EFI_STATUS     ResetStatus,
    UINTN          DataSize,
    VOID          *ResetData
);

typedef EFI_STATUS (EFIAPI *EFI_GET_VARIABLE)(
    CHAR16   *VariableName,
    EFI_GUID *VendorGuid,
    UINT32   *Attributes,
    UINTN    *DataSize,
    VOID     *Data
);

typedef EFI_STATUS (EFIAPI *EFI_GET_NEXT_VARIABLE_NAME)(
    UINTN    *VariableNameSize,
    CHAR16   *VariableName,
    EFI_GUID *VendorGuid
);

typedef EFI_STATUS (EFIAPI *EFI_SET_VARIABLE)(
    CHAR16   *VariableName,
    EFI_GUID *VendorGuid,
    UINT32    Attributes,
    UINTN     DataSize,
    VOID     *Data
);

typedef struct {
    EFI_TABLE_HEADER             Hdr;
    VOID                        *GetTime;
    VOID                        *SetTime;
    VOID                        *GetWakeupTime;
    VOID                        *SetWakeupTime;
    VOID                        *SetVirtualAddressMap;
    VOID                        *ConvertPointer;
    EFI_GET_VARIABLE             GetVariable;
    EFI_GET_NEXT_VARIABLE_NAME   GetNextVariableName;
    EFI_SET_VARIABLE             SetVariable;
    VOID                        *GetNextHighMonotonicCount;
    EFI_RESET_SYSTEM             ResetSystem;
    VOID                        *UpdateCapsule;
    VOID                        *QueryCapsuleCapabilities;
    VOID                        *QueryVariableInfo;
} EFI_RUNTIME_SERVICES;

typedef EFI_STATUS (EFIAPI *EFI_ALLOCATE_PAGES)(
    EFI_ALLOCATE_TYPE     Type,
    EFI_MEMORY_TYPE       MemoryType,
    UINTN                 Pages,
    EFI_PHYSICAL_ADDRESS *Memory
);

typedef EFI_STATUS (EFIAPI *EFI_FREE_PAGES)(
    EFI_PHYSICAL_ADDRESS Memory,
    UINTN                Pages
);

typedef EFI_STATUS (EFIAPI *EFI_ALLOCATE_POOL)(
    EFI_MEMORY_TYPE PoolType,
    UINTN           Size,
    VOID          **Buffer
);

typedef EFI_STATUS (EFIAPI *EFI_FREE_POOL)(VOID *Buffer);

typedef EFI_STATUS (EFIAPI *EFI_WAIT_FOR_EVENT)(
    UINTN      NumberOfEvents,
    EFI_EVENT *Event,
    UINTN     *Index
);

typedef EFI_STATUS (EFIAPI *EFI_HANDLE_PROTOCOL)(
    EFI_HANDLE Handle,
    EFI_GUID  *Protocol,
    VOID     **Interface
);

typedef EFI_STATUS (EFIAPI *EFI_STALL)(UINTN Microseconds);

typedef EFI_STATUS (EFIAPI *EFI_SET_WATCHDOG_TIMER)(
    UINTN   Timeout,
    UINT64  WatchdogCode,
    UINTN   DataSize,
    CHAR16 *WatchdogData
);

typedef EFI_STATUS (EFIAPI *EFI_LOCATE_HANDLE_BUFFER)(
    EFI_LOCATE_SEARCH_TYPE SearchType,
    EFI_GUID              *Protocol,
    VOID                  *SearchKey,
    UINTN                 *NoHandles,
    EFI_HANDLE           **Buffer
);

typedef EFI_STATUS (EFIAPI *EFI_LOCATE_PROTOCOL)(
    EFI_GUID *Protocol,
    VOID     *Registration,
    VOID    **Interface
);

typedef struct {
    UINT8 Type;
    UINT8 SubType;
    UINT8 Length[2];
} EFI_DEVICE_PATH_PROTOCOL;

#define EFI_DEVICE_PATH_PROTOCOL_GUID \
    { 0x09576e91, 0x6d3f, 0x11d2, { 0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b } }

#define EFI_LOADED_IMAGE_PROTOCOL_GUID \
    { 0x5b1b31a1, 0x9562, 0x11d2, { 0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b } }

typedef struct {
    UINT32                    Revision;
    EFI_HANDLE                ParentHandle;
    VOID                     *SystemTable;
    EFI_HANDLE                DeviceHandle;
    EFI_DEVICE_PATH_PROTOCOL *FilePath;
    VOID                     *Reserved;
    UINT32                    LoadOptionsSize;
    VOID                     *LoadOptions;
    VOID                     *ImageBase;
    UINT64                    ImageSize;
    EFI_MEMORY_TYPE           ImageCodeType;
    EFI_MEMORY_TYPE           ImageDataType;
    VOID                     *Unload;
} EFI_LOADED_IMAGE_PROTOCOL;

typedef EFI_STATUS (EFIAPI *EFI_IMAGE_LOAD)(
    BOOLEAN                   BootPolicy,
    EFI_HANDLE                ParentImageHandle,
    EFI_DEVICE_PATH_PROTOCOL *DevicePath,
    VOID                     *SourceBuffer,
    UINTN                     SourceSize,
    EFI_HANDLE               *ImageHandle
);

typedef EFI_STATUS (EFIAPI *EFI_IMAGE_START)(
    EFI_HANDLE  ImageHandle,
    UINTN      *ExitDataSize,
    CHAR16    **ExitData
);

typedef EFI_STATUS (EFIAPI *EFI_EXIT_BOOT_SERVICES)(
    EFI_HANDLE ImageHandle,
    UINTN      MapKey
);

typedef EFI_STATUS (EFIAPI *EFI_CALCULATE_CRC32)(
    VOID   *Data,
    UINTN   DataSize,
    UINT32 *Crc32
);

/* Exact UEFI 2.10 EFI_BOOT_SERVICES layout (44 function pointers after Hdr). */
typedef struct {
    EFI_TABLE_HEADER         Hdr;
    /* Task Priority Services (2) */
    VOID                    *RaiseTPL;
    VOID                    *RestoreTPL;
    /* Memory Services (5) */
    EFI_ALLOCATE_PAGES       AllocatePages;
    EFI_FREE_PAGES           FreePages;
    VOID                    *GetMemoryMap;
    EFI_ALLOCATE_POOL        AllocatePool;
    EFI_FREE_POOL            FreePool;
    /* Event & Timer Services (6) */
    VOID                    *CreateEvent;
    VOID                    *SetTimer;
    EFI_WAIT_FOR_EVENT       WaitForEvent;
    VOID                    *SignalEvent;
    VOID                    *CloseEvent;
    VOID                    *CheckEvent;
    /* Protocol Handler Services (9) */
    VOID                    *InstallProtocolInterface;
    VOID                    *ReinstallProtocolInterface;
    VOID                    *UninstallProtocolInterface;
    EFI_HANDLE_PROTOCOL      HandleProtocol;
    VOID                    *Reserved;
    VOID                    *RegisterProtocolNotify;
    VOID                    *LocateHandle;
    VOID                    *LocateDevicePath;
    VOID                    *InstallConfigurationTable;
    /* Image Services (5) */
    EFI_IMAGE_LOAD           LoadImage;
    EFI_IMAGE_START          StartImage;
    VOID                    *Exit;
    VOID                    *UnloadImage;
    EFI_EXIT_BOOT_SERVICES   ExitBootServices;
    /* Miscellaneous Services (3) */
    VOID                    *GetNextMonotonicCount;
    EFI_STALL                Stall;
    EFI_SET_WATCHDOG_TIMER   SetWatchdogTimer;
    /* DriverSupport Services (2) */
    VOID                    *ConnectController;
    VOID                    *DisconnectController;
    /* Open and Close Protocol Services (3) */
    VOID                    *OpenProtocol;
    VOID                    *CloseProtocol;
    VOID                    *OpenProtocolInformation;
    /* Library Services (5) */
    VOID                    *ProtocolsPerHandle;
    EFI_LOCATE_HANDLE_BUFFER LocateHandleBuffer;
    EFI_LOCATE_PROTOCOL      LocateProtocol;
    VOID                    *InstallMultipleProtocolInterfaces;
    VOID                    *UninstallMultipleProtocolInterfaces;
    /* 32-bit CRC Services (1) */
    EFI_CALCULATE_CRC32      CalculateCrc32;
    /* Miscellaneous Services 2 (3) */
    VOID                    *CopyMem;
    VOID                    *SetMem;
    VOID                    *CreateEventEx;
} EFI_BOOT_SERVICES;

typedef struct {
    EFI_TABLE_HEADER                Hdr;
    CHAR16                         *FirmwareVendor;
    UINT32                          FirmwareRevision;
    EFI_HANDLE                      ConsoleInHandle;
    EFI_SIMPLE_TEXT_INPUT_PROTOCOL *ConIn;
    EFI_HANDLE                      ConsoleOutHandle;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *ConOut;
    EFI_HANDLE                      StandardErrorHandle;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *StdErr;
    EFI_RUNTIME_SERVICES           *RuntimeServices;
    EFI_BOOT_SERVICES              *BootServices;
    UINTN                           NumberOfTableEntries;
    EFI_CONFIGURATION_TABLE        *ConfigurationTable;
} EFI_SYSTEM_TABLE;

/* PI EFI_MP_SERVICES_PROTOCOL */
#define EFI_MP_SERVICES_PROTOCOL_GUID \
    { 0x3fdda605, 0xa76e, 0x4f46, { 0xad, 0x29, 0x12, 0xf4, 0x53, 0x1b, 0x3d, 0x08 } }

#define PROCESSOR_AS_BSP_BIT        0x00000001U
#define PROCESSOR_ENABLED_BIT       0x00000002U
#define PROCESSOR_HEALTH_STATUS_BIT 0x00000004U

typedef struct {
    UINT32 Package;
    UINT32 Core;
    UINT32 Thread;
} EFI_CPU_PHYSICAL_LOCATION;

typedef struct {
    UINT32 Package;
    UINT32 Module;
    UINT32 Tile;
    UINT32 Die;
    UINT32 Core;
    UINT32 Thread;
} EFI_CPU_PHYSICAL_LOCATION2;

typedef struct {
    UINT64                     ProcessorId;
    UINT32                     StatusFlag;
    EFI_CPU_PHYSICAL_LOCATION  Location;
    EFI_CPU_PHYSICAL_LOCATION2 ExtendedInformation;
} EFI_PROCESSOR_INFORMATION;

typedef VOID (EFIAPI *EFI_AP_PROCEDURE)(VOID *ProcedureArgument);
typedef struct _EFI_MP_SERVICES_PROTOCOL EFI_MP_SERVICES_PROTOCOL;

typedef EFI_STATUS (EFIAPI *EFI_MP_SERVICES_GET_NUMBER_OF_PROCESSORS)(
    EFI_MP_SERVICES_PROTOCOL *This,
    UINTN                    *NumberOfProcessors,
    UINTN                    *NumberOfEnabledProcessors
);
typedef EFI_STATUS (EFIAPI *EFI_MP_SERVICES_GET_PROCESSOR_INFO)(
    EFI_MP_SERVICES_PROTOCOL  *This,
    UINTN                      ProcessorNumber,
    EFI_PROCESSOR_INFORMATION *ProcessorInfoBuffer
);
typedef EFI_STATUS (EFIAPI *EFI_MP_SERVICES_STARTUP_ALL_APS)(
    EFI_MP_SERVICES_PROTOCOL *This,
    EFI_AP_PROCEDURE          Procedure,
    BOOLEAN                   SingleThread,
    EFI_EVENT                 WaitEvent,
    UINTN                     TimeoutInMicroSeconds,
    VOID                     *ProcedureArgument,
    UINTN                   **FailedCpuList
);
typedef EFI_STATUS (EFIAPI *EFI_MP_SERVICES_STARTUP_THIS_AP)(
    EFI_MP_SERVICES_PROTOCOL *This,
    EFI_AP_PROCEDURE          Procedure,
    UINTN                     ProcessorNumber,
    EFI_EVENT                 WaitEvent,
    UINTN                     TimeoutInMicroseconds,
    VOID                     *ProcedureArgument,
    BOOLEAN                  *Finished
);
typedef EFI_STATUS (EFIAPI *EFI_MP_SERVICES_SWITCH_BSP)(
    EFI_MP_SERVICES_PROTOCOL *This,
    UINTN                     ProcessorNumber,
    BOOLEAN                   EnableOldBSP
);
typedef EFI_STATUS (EFIAPI *EFI_MP_SERVICES_ENABLEDISABLEAP)(
    EFI_MP_SERVICES_PROTOCOL *This,
    UINTN                     ProcessorNumber,
    BOOLEAN                   EnableAP,
    UINT32                   *HealthFlag
);
typedef EFI_STATUS (EFIAPI *EFI_MP_SERVICES_WHOAMI)(
    EFI_MP_SERVICES_PROTOCOL *This,
    UINTN                    *ProcessorNumber
);

struct _EFI_MP_SERVICES_PROTOCOL {
    EFI_MP_SERVICES_GET_NUMBER_OF_PROCESSORS GetNumberOfProcessors;
    EFI_MP_SERVICES_GET_PROCESSOR_INFO       GetProcessorInfo;
    EFI_MP_SERVICES_STARTUP_ALL_APS          StartupAllAPs;
    EFI_MP_SERVICES_STARTUP_THIS_AP          StartupThisAP;
    EFI_MP_SERVICES_SWITCH_BSP               SwitchBSP;
    EFI_MP_SERVICES_ENABLEDISABLEAP          EnableDisableAP;
    EFI_MP_SERVICES_WHOAMI                   WhoAmI;
};

/* EFI_PCI_IO_PROTOCOL */
#define EFI_PCI_IO_PROTOCOL_GUID \
    { 0x4cf5b200, 0x68b8, 0x4ca5, { 0x9e, 0xec, 0xb2, 0x3e, 0x3f, 0x50, 0x02, 0x9a } }

typedef enum {
    EfiPciIoWidthUint8,
    EfiPciIoWidthUint16,
    EfiPciIoWidthUint32,
    EfiPciIoWidthUint64,
    EfiPciIoWidthFifoUint8,
    EfiPciIoWidthFifoUint16,
    EfiPciIoWidthFifoUint32,
    EfiPciIoWidthFifoUint64,
    EfiPciIoWidthFillUint8,
    EfiPciIoWidthFillUint16,
    EfiPciIoWidthFillUint32,
    EfiPciIoWidthFillUint64,
    EfiPciIoWidthMaximum
} EFI_PCI_IO_PROTOCOL_WIDTH;

typedef enum {
    EfiPciIoAttributeOperationGet,
    EfiPciIoAttributeOperationSet,
    EfiPciIoAttributeOperationEnable,
    EfiPciIoAttributeOperationDisable,
    EfiPciIoAttributeOperationSupported,
    EfiPciIoAttributeOperationMaximum
} EFI_PCI_IO_PROTOCOL_ATTRIBUTE_OPERATION;

#define EFI_PCI_IO_ATTRIBUTE_MEMORY      0x0002ULL
#define EFI_PCI_IO_ATTRIBUTE_BUS_MASTER  0x0004ULL
#define EFI_PCI_DEVICE_ENABLE            0x0007ULL

typedef struct _EFI_PCI_IO_PROTOCOL EFI_PCI_IO_PROTOCOL;

typedef EFI_STATUS (EFIAPI *EFI_PCI_IO_PROTOCOL_CONFIG)(
    EFI_PCI_IO_PROTOCOL      *This,
    EFI_PCI_IO_PROTOCOL_WIDTH Width,
    UINT32                    Offset,
    UINTN                     Count,
    VOID                     *Buffer
);

typedef struct {
    EFI_PCI_IO_PROTOCOL_CONFIG Read;
    EFI_PCI_IO_PROTOCOL_CONFIG Write;
} EFI_PCI_IO_PROTOCOL_CONFIG_ACCESS;

typedef EFI_STATUS (EFIAPI *EFI_PCI_IO_PROTOCOL_GET_LOCATION)(
    EFI_PCI_IO_PROTOCOL *This,
    UINTN               *SegmentNumber,
    UINTN               *BusNumber,
    UINTN               *DeviceNumber,
    UINTN               *FunctionNumber
);

typedef EFI_STATUS (EFIAPI *EFI_PCI_IO_PROTOCOL_ATTRIBUTES)(
    EFI_PCI_IO_PROTOCOL                  *This,
    EFI_PCI_IO_PROTOCOL_ATTRIBUTE_OPERATION Operation,
    UINT64                                Attributes,
    UINT64                               *Result
);

struct _EFI_PCI_IO_PROTOCOL {
    VOID                             *PollMem;
    VOID                             *PollIo;
    EFI_PCI_IO_PROTOCOL_CONFIG_ACCESS Mem;
    EFI_PCI_IO_PROTOCOL_CONFIG_ACCESS Io;
    EFI_PCI_IO_PROTOCOL_CONFIG_ACCESS Pci;
    VOID                             *CopyMem;
    VOID                             *Map;
    VOID                             *Unmap;
    VOID                             *AllocateBuffer;
    VOID                             *FreeBuffer;
    VOID                             *Flush;
    EFI_PCI_IO_PROTOCOL_GET_LOCATION  GetLocation;
    EFI_PCI_IO_PROTOCOL_ATTRIBUTES    Attributes;
    VOID                             *GetBarAttributes;
    VOID                             *SetBarAttributes;
    UINT64                            RomSize;
    VOID                             *RomImage;
};

/* Simple File System & File Protocol */
#define EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID \
    { 0x964e5b22, 0x6459, 0x11d2, { 0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b } }

#define EFI_FILE_MODE_READ    0x0000000000000001ULL
#define EFI_FILE_MODE_WRITE   0x0000000000000002ULL
#define EFI_FILE_MODE_CREATE  0x8000000000000000ULL
#define EFI_FILE_DIRECTORY    0x0000000000000010ULL

typedef struct _EFI_FILE_PROTOCOL EFI_FILE_PROTOCOL;

typedef EFI_STATUS (EFIAPI *EFI_FILE_OPEN)(
    EFI_FILE_PROTOCOL  *This,
    EFI_FILE_PROTOCOL **NewHandle,
    CHAR16             *FileName,
    UINT64              OpenMode,
    UINT64              Attributes
);
typedef EFI_STATUS (EFIAPI *EFI_FILE_CLOSE)(EFI_FILE_PROTOCOL *This);
typedef EFI_STATUS (EFIAPI *EFI_FILE_DELETE)(EFI_FILE_PROTOCOL *This);
typedef EFI_STATUS (EFIAPI *EFI_FILE_READ)(EFI_FILE_PROTOCOL *This, UINTN *BufferSize, VOID *Buffer);
typedef EFI_STATUS (EFIAPI *EFI_FILE_WRITE)(EFI_FILE_PROTOCOL *This, UINTN *BufferSize, VOID *Buffer);
typedef EFI_STATUS (EFIAPI *EFI_FILE_FLUSH)(EFI_FILE_PROTOCOL *This);

struct _EFI_FILE_PROTOCOL {
    UINT64          Revision;
    EFI_FILE_OPEN   Open;
    EFI_FILE_CLOSE  Close;
    EFI_FILE_DELETE Delete;
    EFI_FILE_READ   Read;
    EFI_FILE_WRITE  Write;
    VOID           *GetPosition;
    VOID           *SetPosition;
    VOID           *GetInfo;
    VOID           *SetInfo;
    EFI_FILE_FLUSH  Flush;
};

typedef struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_OPEN_VOLUME)(
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *This,
    EFI_FILE_PROTOCOL              **Root
);

struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL {
    UINT64                                      Revision;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_OPEN_VOLUME OpenVolume;
};

/* HII Database Protocol */
#define EFI_HII_DATABASE_PROTOCOL_GUID \
    { 0xef9fc172, 0xa1b2, 0x4693, { 0xb3, 0x27, 0x6d, 0x32, 0xfc, 0x41, 0x60, 0x42 } }

typedef VOID *EFI_HII_HANDLE;
typedef struct _EFI_HII_DATABASE_PROTOCOL EFI_HII_DATABASE_PROTOCOL;

typedef EFI_STATUS (EFIAPI *EFI_HII_DATABASE_EXPORT_PACKS)(
    CONST EFI_HII_DATABASE_PROTOCOL *This,
    EFI_HII_HANDLE                   Handle,
    UINTN                           *BufferSize,
    VOID                            *Buffer
);

struct _EFI_HII_DATABASE_PROTOCOL {
    VOID                          *NewPackageList;
    VOID                          *RemovePackageList;
    VOID                          *UpdatePackageList;
    VOID                          *ListPackageLists;
    EFI_HII_DATABASE_EXPORT_PACKS  ExportPackageLists;
    VOID                          *RegisterPackageNotify;
    VOID                          *UnregisterPackageNotify;
    VOID                          *FindKeyboardLayouts;
    VOID                          *GetKeyboardLayout;
    VOID                          *SetKeyboardLayout;
    VOID                          *GetPackageListHandle;
};

/* ACPI 2.0 RSDP & FADT */
#define EFI_ACPI_20_TABLE_GUID \
    { 0x8868e871, 0xe4f1, 0x11d3, { 0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81 } }

#define ACPI_GAS_SYSTEM_MEMORY  0
#define ACPI_GAS_SYSTEM_IO      1
#define ACPI_GAS_PCI_CONFIG     2
#define ACPI_FADT_RESET_REG_SUP (1U << 10)

#pragma pack(push, 1)
typedef struct {
    char   Signature[8];
    UINT8  Checksum;
    char   OemId[6];
    UINT8  Revision;
    UINT32 RsdtAddress;
    UINT32 Length;
    UINT64 XsdtAddress;
    UINT8  ExtendedChecksum;
    UINT8  Reserved[3];
} ACPI_RSDP_V2;

typedef struct {
    char   Signature[4];
    UINT32 Length;
    UINT8  Revision;
    UINT8  Checksum;
    char   OemId[6];
    char   OemTableId[8];
    UINT32 OemRevision;
    UINT32 CreatorId;
    UINT32 CreatorRevision;
} ACPI_SDT_HEADER;

typedef struct {
    UINT8  AddressSpaceId;
    UINT8  RegisterBitWidth;
    UINT8  RegisterBitOffset;
    UINT8  AccessSize;
    UINT64 Address;
} ACPI_GAS;

typedef struct {
    ACPI_SDT_HEADER Header;
    UINT32 FirmwareCtrl;
    UINT32 Dsdt;
    UINT8  Reserved;
    UINT8  PreferredPmProfile;
    UINT16 SciInt;
    UINT32 SmiCmd;
    UINT8  AcpiEnable;
    UINT8  AcpiDisable;
    UINT8  S4BiosReq;
    UINT8  PStateCnt;
    UINT32 Pm1aEvtBlk;
    UINT32 Pm1bEvtBlk;
    UINT32 Pm1aCntBlk;
    UINT32 Pm1bCntBlk;
    UINT32 Pm2CntBlk;
    UINT32 PmTmrBlk;
    UINT32 Gpe0Blk;
    UINT32 Gpe1Blk;
    UINT8  Pm1EvtLen;
    UINT8  Pm1CntLen;
    UINT8  Pm2CntLen;
    UINT8  PmTmrLen;
    UINT8  Gpe0BlkLen;
    UINT8  Gpe1BlkLen;
    UINT8  Gpe1Base;
    UINT8  CstCnt;
    UINT16 PLvl2Lat;
    UINT16 PLvl3Lat;
    UINT16 FlushSize;
    UINT16 FlushStride;
    UINT8  DutyOffset;
    UINT8  DutyWidth;
    UINT8  DayAlrm;
    UINT8  MonAlrm;
    UINT8  Century;
    UINT16 IaPcBootArch;
    UINT8  Reserved2;
    UINT32 Flags;
    ACPI_GAS ResetReg;
    UINT8  ResetValue;
} ACPI_FADT;
#pragma pack(pop)

_Static_assert(offsetof(EFI_RUNTIME_SERVICES, GetVariable) == 72, "RT GetVariable offset");
_Static_assert(offsetof(EFI_RUNTIME_SERVICES, GetNextVariableName) == 80, "RT GetNextVariableName offset");
_Static_assert(offsetof(EFI_RUNTIME_SERVICES, SetVariable) == 88, "RT SetVariable offset");
_Static_assert(offsetof(EFI_RUNTIME_SERVICES, ResetSystem) == 104, "RT ResetSystem offset");
_Static_assert(offsetof(EFI_HII_DATABASE_PROTOCOL, ExportPackageLists) == 32, "HII ExportPackageLists offset");
_Static_assert(offsetof(EFI_BOOT_SERVICES, AllocatePages) == 40, "BS AllocatePages offset");
_Static_assert(offsetof(EFI_BOOT_SERVICES, HandleProtocol) == 152, "BS HandleProtocol offset");
_Static_assert(offsetof(EFI_BOOT_SERVICES, Stall) == 248, "BS Stall offset");
_Static_assert(offsetof(EFI_BOOT_SERVICES, SetWatchdogTimer) == 256, "BS SetWatchdogTimer offset");
_Static_assert(offsetof(EFI_BOOT_SERVICES, LocateHandleBuffer) == 312, "BS LocateHandleBuffer offset");
_Static_assert(offsetof(EFI_BOOT_SERVICES, LocateProtocol) == 320, "BS LocateProtocol offset");
_Static_assert(offsetof(ACPI_FADT, Flags) == 112, "FADT Flags offset");
_Static_assert(offsetof(ACPI_FADT, ResetReg) == 116, "FADT ResetReg offset");
typedef struct {
    UINT32 RedMask;
    UINT32 GreenMask;
    UINT32 BlueMask;
    UINT32 ReservedMask;
} EFI_PIXEL_BITMASK;

typedef enum {
    PixelRedGreenBlueReserved8BitPerColor = 0,
    PixelBlueGreenRedReserved8BitPerColor = 1,
    PixelBitMask = 2,
    PixelBltOnly = 3,
    PixelFormatMax = 4
} EFI_GRAPHICS_PIXEL_FORMAT;

typedef struct {
    UINT32                    Version;
    UINT32                    HorizontalResolution;
    UINT32                    VerticalResolution;
    EFI_GRAPHICS_PIXEL_FORMAT PixelFormat;
    EFI_PIXEL_BITMASK         PixelInformation;
    UINT32                    PixelsPerScanLine;
} EFI_GRAPHICS_OUTPUT_MODE_INFORMATION;

typedef struct {
    UINT32                                MaxMode;
    UINT32                                Mode;
    EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *Info;
    UINTN                                 SizeOfInfo;
    EFI_PHYSICAL_ADDRESS                  FrameBufferBase;
    UINTN                                 FrameBufferSize;
} EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE;

typedef struct _EFI_GRAPHICS_OUTPUT_PROTOCOL {
    VOID                              *QueryMode;
    VOID                              *SetMode;
    VOID                              *Blt;
    EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE *Mode;
} EFI_GRAPHICS_OUTPUT_PROTOCOL;

#define EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID \
    { 0x9042a9de, 0x23dc, 0x4a38, { 0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a } }

_Static_assert(offsetof(ACPI_FADT, ResetValue) == 128, "FADT ResetValue offset");
_Static_assert(offsetof(EFI_GRAPHICS_OUTPUT_PROTOCOL, Mode) == 24, "GOP Mode offset");
_Static_assert(offsetof(EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE, FrameBufferBase) == 24, "GOP FrameBufferBase offset");
_Static_assert(offsetof(EFI_GRAPHICS_OUTPUT_MODE_INFORMATION, PixelsPerScanLine) == 32, "GOP PixelsPerScanLine offset");

static inline BOOLEAN efi_guid_eq(const EFI_GUID *a, const EFI_GUID *b) {
    const UINT64 *pa = (const UINT64 *)a;
    const UINT64 *pb = (const UINT64 *)b;
    return (pa[0] == pb[0] && pa[1] == pb[1]) ? 1 : 0;
}

#endif /* OCSEC_UEFI_H */
