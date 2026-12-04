#!/usr/bin/env python3
"""
qc_inspect.py - Qualcomm firmware inspector (ELF / MBN / TME)  by Littlenine Ennea

    python qc_inspect.py <file> [-v|-vv]
"""

import sys
import os
import re
import json
import math
import struct
import hashlib
import argparse
import subprocess
import tempfile
import collections
import xml.etree.ElementTree as ET

RESET, BOLD, CYAN, GREEN, YELLOW, RED, DIM = (
    "\033[0m", "\033[1m", "\033[96m", "\033[92m", "\033[93m", "\033[91m", "\033[2m")

def c(color, text):
    return f"{color}{text}{RESET}"

def header(title):
    print(f"\n{BOLD}{CYAN}{'='*60}{RESET}\n{BOLD}{CYAN}  {title}{RESET}\n{BOLD}{CYAN}{'='*60}{RESET}")

def section(title):
    print(f"\n{BOLD}{YELLOW}[{title}]{RESET}")

def field(name, value, extra=""):
    extra = f"  {DIM}({extra}){RESET}" if extra else ""
    print(f"  {name:<30} {c(GREEN, str(value))}{extra}")

def hexdump(data, base=0, width=16):
    for i in range(0, len(data), width):
        chunk = data[i:i+width]
        hx = ' '.join(f'{b:02x}' for b in chunk)
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print(f"  {DIM}0x{base+i:08x}:{RESET}  {hx:<{width*3}}  {asc}")

def hexs(v):
    return f"0x{v:x}"

# elf constants (standard EM ids + descriptions, matches sectools naming)
ELF_MAGIC = b'\x7fELF'
EM = {0x00: "None", 0x01: "AT&T WE 32100", 0x02: "SPARC", 0x03: "x86", 0x08: "MIPS",
      0x14: "PowerPC", 0x16: "S390", 0x28: "ARM 32-bit architecture (AARCH32)",
      0x2A: "SuperH", 0x32: "IA-64", 0x3E: "x86-64",
      0xB7: "ARM 64-bit architecture (AARCH64)", 0xF3: "RISC-V"}
ELF_TYPE = {0: "NONE (No file type)", 1: "REL (Relocatable file)", 2: "EXEC (Executable file)",
            3: "DYN (Shared object file)", 4: "CORE (Core file)"}
PT = {0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 5: "SHLIB", 6: "PHDR"}

# qualcomm p_flags high byte: segment type = bits 24..26, page mode = bit 20
P_FLAGS_OS_SEGMENT_TYPE_MASK = 0x07000000
P_FLAGS_OS_PAGE_MODE_MASK = 0x00100000
OS_SEG_TYPE = {0: "L4", 1: "AMSS", 2: "HASH", 3: "BOOT", 4: "L4BSP",
               5: "SWAPPED", 6: "SWAP_POOL", 7: "PHDR"}
OS_SEG_HASH, OS_SEG_PHDR = 2, 7

def os_segment_type(p_flags):
    return (p_flags & P_FLAGS_OS_SEGMENT_TYPE_MASK) >> 24

def os_segment_type_str(p_flags):
    t = os_segment_type(p_flags)
    if t == OS_SEG_HASH:
        return "HASH (Hash Table Segment)"
    if t == OS_SEG_PHDR:
        return "PHDR (Encapsulates ELF Header and Program Header Table)"
    return f"0x{t} (Meaning is OS specific)"

# hash table segment field decodings (sectools defines)
HASH_TABLE_ALGO = {0: ("NA", 0), 2: ("SHA256", 32), 3: ("SHA384", 48), 5: ("SHA512", 64),
                   0x80000002: ("SHA256-ZI", 32), 0x80000003: ("SHA384-ZI", 48),
                   0x80000005: ("SHA512-ZI", 64)}
MEASUREMENT_TARGET = {0: "Measurement not to be recorded",
                      1: "Hardware Measurement Register #1", 2: "Hardware Measurement Register #2",
                      3: "Firmware Measurement Register #1", 4: "Firmware Measurement Register #2",
                      5: "Firmware Measurement Register #3", 6: "Firmware Measurement Register #4"}
OEM_RCH_ALGO = {0: "NA", 2: "SHA256", 3: "SHA384", 5: "SHA512"}
OEM_LIFECYCLE = {1: "Development", 2: "Production"}
FALSE_TRUE = {1: "False", 2: "True"}
DEBUG_DESC = {1: "Nop", 2: "Disable", 3: "Enable (for devices with matching serial number)"}
NUM_SOC_HW_VERS, NUM_SERIALS = 12, 8

# metadata flags are 2-bit fields (FALSE=1, TRUE=2): (mask, label, is_debug)
META_FLAGS = [(3, "Bound to SoC Hardware Versions", False),
              (12, "Bound to Product Segment ID", False),
              (48, "Bound to JTAG ID", False),
              (192, "Bound to Serial Numbers", False),
              (768, "Bound to OEM ID", False),
              (3072, "Bound to OEM Product ID", False),
              (12288, "Bound to SoC Lifecycle State", False),
              (49152, "Bound to OEM Lifecycle State", False),
              (196608, "Bound to OEM Root Certificate Hash", False),
              (786432, "JTAG Debug", True),
              (3145728, "Transfer Root", False)]

def _lsb(mask):
    return (mask & -mask).bit_length() - 1

def _flag(flags, mask):
    return (flags & mask) >> _lsb(mask)

# tme tlv grammar: tag id -> (name, type) and enum decodes, from sectools tme_tags/tme_enums.json
TME_TAGS = {
    32896: ('EntitlementCertificate', 'map'),
    33025: ('CertificateVersion', 'int'),
    33026: ('KeyIdentifier', 'int'),
    33027: ('AlgorithmIdentifier', 'int'),
    33040: ('EntitlementChain', 'map'),
    33041: ('RootEntitlement', 'map'),
    33042: ('IntermediateEntitlement', 'map'),
    33152: ('Entitlements', 'map'),
    33279: ('Signature', 'byteArray'),
    33408: ('AttestationEntitlement', 'map'),
    33409: ('BootEntitlement', 'map'),
    33410: ('DebugEntitlement', 'map'),
    33411: ('CommandEntitlement', 'map'),
    33412: ('OemRootEntitlement', 'map'),
    33413: ('IntermediateAttestationCertificate', 'map'),
    33296: ('ConfigData', 'byteArray'),
    33424: ('DebugPolicyData', 'map'),
    33425: ('ImageDescriptor', 'map'),
    33426: ('RomPatchData', 'map'),
    33427: ('FuseOverwriteData', 'map'),
    33428: ('BootEntitlementData', 'map'),
    33431: ('AttestationData', 'map'),
    33536: ('InstanceVersion', 'int'),
    33537: ('SecurityVersion', 'int'),
    33552: ('AttestationClaimSetVector', 'int'),
    33553: ('AttestationModes', 'int'),
    33555: ('AttestationCBORContainer', 'byteArray'),
    33568: ('PublicKeyAttributes', 'int'),
    33584: ('AuthorizedDebugVector', 'byteArray'),
    33585: ('AuthorizedDebugOptions', 'int'),
    33586: ('AuthorizedTestSignedImageVector', 'byteArray'),
    33587: ('AuthorizedDebugIPScanDumpPolicyVector', 'byteArray'),
    33588: ('AuthorizedDebugQADDumpPolicyVector', 'byteArray'),
    33589: ('AuthorizedDebugMemDumpPolicyVector', 'byteArray'),
    33590: ('AuthorizedDebugRTQADDumpPolicyVector', 'byteArray'),
    33600: ('CommandAuthorizationVector', 'int'),
    33617: ('ImageDescriptorSoftwareComponentIdentifier', 'int'),
    33618: ('MeasurementRegisterTarget', 'int'),
    33632: ('DebugVector', 'byteArray'),
    33633: ('DebugOptions', 'int'),
    33634: ('CrashDumpVector', 'int'),
    33635: ('TestSignedImageVector', 'byteArray'),
    33636: ('DebugIPScanDumpPolicyVector', 'byteArray'),
    33637: ('DebugQADDumpPolicyVector', 'byteArray'),
    33638: ('DebugMemDumpPolicyVector', 'byteArray'),
    33639: ('DebugRTQADDumpPolicyVector', 'byteArray'),
    33640: ('RomIdentifier', 'int'),
    33641: ('RomPatch', 'byteArray'),
    33644: ('WriteProtectionOverwriteVector', 'long'),
    33645: ('OverwriteCommandSequence', 'byteArray'),
    33663: ('InstantiationConstraints', 'int'),
    33664: ('ChipConstraints', 'map'),
    33665: ('SubsystemAuthorizationVector', 'mapArray'),
    33666: ('DebugVectorToQad', 'byteArray'),
    33668: ('ImageDescHashValues', 'map'),
    33669: ('RomPatchDescriptor', 'mapArray'),
    33670: ('ImageDescAddressSize', 'map'),
    33672: ('SubsystemDebugOptions', 'mapArray'),
    33673: ('TestSignedImageHashList', 'mapArray'),
    33674: ('OemTestRootCaHashValues', 'map'),
    33675: ('FingerprintHashValue', 'map'),
    33676: ('OemCrashDumpPublicKey', 'map'),
    33680: ('PublicKey', 'map'),
    33792: ('RootKeysetVersion', 'int'),
    33793: ('SocHardwareVersion', 'int'),
    33795: ('OemIdentifier', 'int'),
    33796: ('OemProductIdentifier', 'int'),
    33797: ('SocLifeCycleState', 'int'),
    33799: ('SocFeatureIdentifier', 'int'),
    33800: ('SocJtagIdentifier', 'int'),
    33801: ('OemLifeCycleState', 'int'),
    33808: ('CurveIdentifier', 'int'),
    33809: ('PublicKeyValue', 'byteArray'),
    33826: ('BootSubsystemSoftwareComponentIdentifier', 'int'),
    33827: ('RootSigningCaIdentifier', 'int'),
    33856: ('HashAlgorithmIdentifier', 'int'),
    33857: ('HashArray', 'byteArray'),
    33864: ('ImageAddress', 'long'),
    33865: ('ImageSize', 'long'),
    33872: ('SubsysIdentifier', 'int'),
    33873: ('SubsysDebugOptions', 'int'),
    33926: ('HashValues', 'map'),
    33927: ('ChipUniqueIdentifier', 'map'),
    33928: ('OemRcHash', 'map'),
    33929: ('OemBatchKeyHash', 'map'),
    34064: ('ProductIdentifier', 'int'),
    34065: ('SerialNumber', 'intArray'),
    34304: ('BootManifest', 'map'),
    34305: ('BootManifestHashTable', 'map'),
    34306: ('BootManifestHashTableEntry', 'mapArray'),
    34307: ('ImageDescriptorArray', 'mapArray'),
    5: ('CmdShaInit', 'map'),
    6: ('CmdShaUpdate', 'map'),
    7: ('CmdShaFinal', 'map'),
    8: ('CmdShaRegionUpdate', 'map'),
    385: ('SvcSocProvisioning', 'map'),
    386: ('SvcImageAuthentication', 'map'),
    387: ('SvcAuthenticatedDebugReenable', 'map'),
    388: ('SvcRomPatch', 'map'),
    29061: ('SvcSpuProvisioning', 'map'),
    390: ('SvcDebugPolicy', 'map'),
    391: ('SvcSocActivation', 'map'),
    392: ('SvcDynamiceFuseOverwrite', 'map'),
    393: ('SvcStaticFuseOverwrite', 'map'),
    394: ('SvcBootEntitlement', 'map'),
    395: ('SvcTerminate', 'map'),
    396: ('SvcVerifyAttestation', 'map'),
    397: ('SvcSocTerminate', 'map'),
    398: ('SvcApmSocProvInit', 'map'),
    399: ('SvcApmSocProvision', 'map'),
    400: ('SvcApmCertCheck', 'map'),
    401: ('SvcCertOceEckaPullProvision', 'map'),
    49153: ('CmdMinorVersion', 'data_short'),
    49154: ('CmdMajorVersion', 'data_short'),
    49155: ('CmdStatus', 'data_short'),
    49169: ('CmdReserved1', 'reserve1'),
    49170: ('CmdReserved2', 'reserve2'),
    49171: ('CmdReserved3', 'reserve3'),
    49172: ('CmdReserved4', 'reserve4'),
    49173: ('CmdConstLen4', 'int'),
    49184: ('CmdAddress', 'int'),
    49185: ('CmdLength', 'int'),
    49186: ('CmdInfraNonce', 'data_byteArray'),
    49187: ('CmdSocNonce', 'data_byteArray'),
    49188: ('CmdInitialVector', 'data_byteArray'),
    49189: ('CmdSigningAlgorithmId', 'data_byte'),
    49190: ('CmdSignature', 'data_byteArray'),
    49191: ('EncryptedCommandSequence', 'data_byteArray'),
    49192: ('AeadMac', 'data_byteArray'),
    49193: ('CertLen', 'data_short'),
    49194: ('CertOffset', 'data_short'),
    49232: ('ShaMode', 'data_byte'),
    49233: ('ShaRegionId', 'data_short'),
    49409: ('CipherSuite', 'data_byte'),
    49410: ('FamilyKeySet', 'data_byte'),
    49411: ('DerivationKeyVersion', 'data_byte'),
    49412: ('DevelopmentMode', 'data_byte'),
    49665: ('CmdOemId', 'int'),
    49666: ('CmdModelId', 'int'),
    49921: ('CmdDebugOptions', 'data_byte'),
    50433: ('ApplianceEphemeralKey', 'data_byteArray'),
    50689: ('CurveIdentifierDataOnly', 'data_byte'),
    50945: ('CmdOperationalMode', 'data_byte'),
    65533: ('CertTodo', 'data_byte'),
    65534: ('CmdCryptoTodo', 'data_byte'),
    65535: ('CmdSvcTodo', 'data_byte'),
}

TME_ENUMS = {
    33026: ('exclusive', {1: 'QTI_ENTITLEMENT_ROOT_KID', 2: 'QTI_CODE_SIGNING_ROOT_KID', 3: 'OEM_ENTITLEMENT_KID', 4: 'INTERMEDIATE_CA_SIGNING_KID', 130: 'QTI_TEST_CODE_SIGNING_ROOT_KID'}),
    33027: ('exclusive', {0: 'NONE', 1: 'ECDSA_P384_SHA384', 2: 'ECDSA_P521_SHA512'}),
    33552: ('mask', {1: 'NONCE', 2: 'UE_ID', 4: 'SECURE_BOOT_STATE', 8: 'DEBUG_STATE', 16: 'SEC_VERS_TME_HW_AGENT_ROM', 32: 'SEC_VERS_TME_HW_CPU_ROM', 64: 'SEC_VERS_SOC_ROM', 128: 'SEC_VERS_TME_HW_CPU_IMAGE', 256: 'OEM_ID', 512: 'SP_ID', 1024: 'OEM_PRODUCT_ID', 2048: 'QTI_PRODUCT_ID', 8192: 'SOC_LCS', 16384: 'FEATURE_STATE', 32768: 'HW_STATE_REPORT', 65536: 'CLIENT_CONTEXT', 131072: 'ROOT_KEYSET_STATE_VECTOR', 262144: 'SOC_PROVISIONING_KEY_VERSION', 524288: 'MEASUREMENT_REGISTER_0', 1048576: 'MEASUREMENT_REGISTER_1'}),
    33553: ('exclusive', {1: 'PRIVACY_PRESERVING', 2: 'NONPRIVACY_PRESERVING'}),
    33568: ('mask', {0: 'NONE', 1: 'IS_DELEGATE_K_TEST', 2: 'IS_DELEGATE_K_CA'}),
    33585: ('mask', {0: 'NONE', 1: 'PERMANENT_UNLOCK', 2: 'PERSIST_ON_RESET', 4: 'ASSERT_QTI_OWNERSHIP', 8: 'FORCE_SEQ_ROM', 16: 'DISABLE_SYSTEM_WATCHDOG', 32: 'ALLOW_SYSTEM_WATCHDOG_ACCESS'}),
    33600: ('mask', {2: 'SPR', 4: 'IAR', 8: 'ADRR', 16: 'RPR', 64: 'DPR', 128: 'SAR', 256: 'DFOR', 512: 'SFOR', 1024: 'BER', 2048: 'STR'}),
    33617: ('exclusive', {2: 'MODEM_SS_SWID', 3: 'VIP_SS_SWID', 5: 'TZ_CONFIG_SS_SWID', 7: 'QTEE_SS_SWID', 9: 'UEFI_SS_SWID', 21: 'QHEE_SS_SWID', 31: 'CMNLIB_SS_SWID', 32: 'SHRM_SS_SWID', 33: 'AOP_SS_SWID', 34: 'OEM_MISC_SS_SWID', 35: 'QTI_MISC_SS_SWID', 36: 'QUPV3_SS_SWID', 37: 'XBL_CONFIG_SS_SWID', 39: 'UEFI_FV_SS_SWID', 43: 'SEC_ELF_SS_SWID', 49: 'CPUCP_SS_SWID', 50: 'APP_SS_SWID', 53: 'TME_FW_SS_SWID', 54: 'XBL_SC_SS_SWID', 55: 'TME_SEQ_SS_SWID', 56: 'BTSS_SWID', 65: 'XBL_SC_EXT_SS_SWID', 66: 'XBL_RAM_DUMP_SS_SWID', 72: 'BTSS_LIC_SWID', 73: 'BTSS_CFG_SWID', 74: 'OEM_BOOT_MANIF_HASH_TBL_SWID', 75: 'QTI_BOOT_MANIF_HASH_TBL_SWID', 77: 'CPUSYS_VM_SS_SWID', 78: 'QTI_BOOT_MANIFEST_SWID', 79: 'OEM_BOOT_MANIFEST_SWID', 80: 'UPDATE_MANIFEST_SWID', 106: 'MVM_FW_SS_SWID', 137: 'SOCCP_DEBUG_SS_SWID', 145: 'PDP_SS_SWID', 148: 'TME_CONFIG', 149: 'XBL_AC_CONFIG', 150: 'TZ_AC_CONFIG', 151: 'HYP_AC_CONFIG', 152: 'OOBMSS_TEE', 153: 'OOBMSS_QC_DTB', 154: 'OOBMSS_NS', 161: 'TZ_QTI_CONFIG', 512: 'TME_SIGNED_CMD_SWID'}),
    33618: ('exclusive', {0: 'NA', 1: 'HMR_1', 2: 'HMR_2', 3: 'FMR_1', 4: 'FMR_2', 5: 'FMR_3', 6: 'FMR_4'}),
    33633: ('mask', {0: 'NONE', 1: 'PERMANENT_UNLOCK', 2: 'PERSIST_ON_RESET', 4: 'ASSERT_QTI_OWNERSHIP', 8: 'FORCE_SEQ_ROM', 16: 'DISABLE_SYSTEM_WATCHDOG', 32: 'ALLOW_SYSTEM_WATCHDOG_ACCESS'}),
    33634: ('mask', {1: 'MINI_DUMP', 2: 'NS_FULL_DUMP', 4: 'SEC_FULL_DUMP'}),
    33640: ('exclusive', {1: 'TME_SEQ_RID', 2: 'TME_CPU_RID', 3: 'SOC_RID', 4: 'TME_SEQ_ROM_RID'}),
    33663: ('mask', {1: 'IS_SOC_ROOT_KSET_VER_BOUND', 2: 'IS_SOC_HW_VERSION_BOUND', 4: 'IS_CHIP_UNIQUE_ID_BOUND', 8: 'IS_OEM_ID_BOUND', 16: 'IS_OEM_PROD_ID_BOUND', 32: 'IS_OEM_RC_HASH_BOUND', 64: 'IS_SOC_LCS_BOUND', 128: 'IS_FEAT_ID_BOUND', 256: 'IS_JTAG_ID_BOUND', 512: 'IS_NONCE_BOUND', 1024: 'IS_FINGERPRINT_BOUND', 2048: 'IS_QTI_OWNERSHIP_ASSERTION_BOUND', 4096: 'IS_OEM_LCS_BOUND', 8192: 'IS_OEM_BATCH_KEY_HASH_BOUND'}),
    33797: ('mask', {1: 'BLANK', 2: 'PERSONALIZED', 32: 'OPERATIONAL_EXT', 128: 'RMA', 2048: 'OPERATIONAL_INT', 16384: 'RECOVERY', 32768: 'TERMINATED'}),
    33801: ('mask', {2: 'DEVELOPMENT', 13: 'PRODUCTION'}),
    33808: ('exclusive', {1: 'P-256', 2: 'P-384', 3: 'P-521'}),
    33826: ('exclusive', {2: 'MODEM_SS_SWID', 3: 'VIP_SS_SWID', 5: 'TZ_CONFIG_SS_SWID', 7: 'QTEE_SS_SWID', 9: 'UEFI_SS_SWID', 21: 'QHEE_SS_SWID', 31: 'CMNLIB_SS_SWID', 32: 'SHRM_SS_SWID', 33: 'AOP_SS_SWID', 34: 'OEM_MISC_SS_SWID', 35: 'QTI_MISC_SS_SWID', 36: 'QUPV3_SS_SWID', 37: 'XBL_CONFIG_SS_SWID', 39: 'UEFI_FV_SS_SWID', 43: 'SEC_ELF_SS_SWID', 49: 'CPUCP_SS_SWID', 50: 'APP_SS_SWID', 53: 'TME_FW_SS_SWID', 54: 'XBL_SC_SS_SWID', 55: 'TME_SEQ_SS_SWID', 56: 'BTSS_SWID', 65: 'XBL_SC_EXT_SS_SWID', 66: 'XBL_RAM_DUMP_SS_SWID', 72: 'BTSS_LIC_SWID', 73: 'BTSS_CFG_SWID', 74: 'OEM_BOOT_MANIF_HASH_TBL_SWID', 75: 'QTI_BOOT_MANIF_HASH_TBL_SWID', 77: 'CPUSYS_VM_SS_SWID', 78: 'QTI_BOOT_MANIFEST_SWID', 79: 'OEM_BOOT_MANIFEST_SWID', 80: 'UPDATE_MANIFEST_SWID', 106: 'MVM_FW_SS_SWID', 137: 'SOCCP_DEBUG_SS_SWID', 145: 'PDP_SS_SWID', 148: 'TME_CONFIG', 149: 'XBL_AC_CONFIG', 150: 'TZ_AC_CONFIG', 151: 'HYP_AC_CONFIG', 152: 'OOBMSS_TEE', 153: 'OOBMSS_QC_DTB', 154: 'OOBMSS_NS', 161: 'TZ_QTI_CONFIG', 512: 'TME_SIGNED_CMD_SWID'}),
    33827: ('mask', {1: 'QTI_CA_ID', 2: 'OEM_CA_ID', 4: 'DELEGATE_K_ID'}),
    33856: ('exclusive', {2: 'SHA256', 3: 'SHA384', 5: 'SHA512'}),
    33872: ('exclusive', {0: 'TME_SEQ_SS_MSID', 1: 'TME_CPU_SS_MSID', 2: 'AOP_SS_MSID', 3: 'SHRM_SS_MSID', 4: 'CPUCP_SS_MSID', 16: 'AP_SEC_SS_MSID', 17: 'AP_NSEC_SS_MSID', 18: 'HYP_SS_MSID', 32: 'MODEM_SS_MSID', 48: 'ADSP_SS_MSID', 49: 'CDSP_SS_MSID', 50: 'SLPI_SS_MSID', 51: 'CAMERA_SS_MSID', 52: 'LPASS_SS_MSID', 53: 'NSP_SS_MSID', 54: 'GPU_SS_MSID', 55: 'WLAN_SS_MSID', 56: 'SOCCP_SS_MSID', 57: 'DCP_SS_MSID', 58: 'OOB_NSEC_SS_MSID', 59: 'OOB_SEC_SS_MSID'}),
    49189: ('exclusive', {0: 'NONE', 1: 'ECDSA_P384_SHA384', 2: 'ECDSA_P521_SHA512'}),
    49412: ('exclusive', {0: 'FALSE', 1: 'TRUE'}),
    50689: ('exclusive', {1: 'P-256', 2: 'P-384', 3: 'P-521'}),
    50945: ('exclusive', {0: 'OPERATIONAL_EXT', 1: 'OPERATIONAL_INT'}),
}

# tme parent tag -> ordered child tag ids (for positional cmd headers), from tme_relations.json
TME_RELATIONS = {
    32896: [33025, 33026, 33027, 33152, 33279],
    33152: [33408, 33409, 33410, 33411, 33412, 33413],
    33408: [33536, 33555, 33663, 33664, 33680],
    33413: [33536, 33555, 33663, 33664, 33680],
    33409: [33536, 33568, 33663, 33664, 33665, 33680],
    33410: [33536, 33584, 33585, 33586, 33587, 33588, 33589, 33590, 33663, 33664, 33680],
    33411: [33536, 33600, 33663, 33664, 33680],
    33412: [33536, 33568, 33663, 33664, 33680],
    33424: [33632, 33633, 33634, 33635, 33636, 33637, 33638, 33639, 33664, 33672, 33673, 33674, 33675, 33676],
    33425: [33537, 33617, 33618, 33664, 33668, 33670, 33675],
    33426: [33664, 33669, 33675],
    33427: [33644, 33645, 33664, 33675],
    33428: [33664, 33675],
    33431: [33664, 33675],
    33664: [33792, 33793, 33795, 33796, 33797, 33799, 33800, 33801, 33927, 33928, 33929],
    33665: [33826, 33827],
    33668: [33856, 33857],
    33669: [33537, 33640, 33641],
    33670: [33864, 33865],
    33672: [33872, 33873],
    33673: [33826, 33926],
    33674: [33856, 33857],
    33675: [33856, 33857],
    33676: [33808, 33809],
    33680: [33808, 33809],
    33926: [33856, 33857],
    33927: [34064, 34065],
    33928: [33856, 33857],
    33929: [33856, 33857],
    34305: [34306],
    34306: [33826, 33926],
    34307: [33537, 33617, 33618, 33664, 33668, 33670, 33675],
    5: [49232, 49169],
    6: [49170, 49184, 49185],
    7: [49170],
    8: [49233],
    385: [49153, 49154, 49409, 49410, 49411, 49412, 49186, 49187, 49188, 49191, 49192],
    386: [49153, 49154, 49189, 49171, 33425, 33279, 32896],
    387: [49153, 49154, 49189, 49169, 49921, 49169, 49187, 33632, 49190, 32896],
    388: [49153, 49154, 49189, 49170, 49412, 33426, 33279, 32896],
    398: [49153, 49154, 49171, 49412],
    399: [49153, 49154, 49188, 49191, 49192, 49186],
    400: [49153, 49154, 49193, 49194, 50689, 49171],
    401: [49153, 49154, 50689, 49171],
    29061: [49153, 49154, 49409, 49171, 49186, 49187, 49188, 50433, 49191, 49192],
    390: [49153, 49154, 49189, 49171, 33424, 33279, 32896],
    391: [49153, 49154, 49189, 49169, 50945, 49169, 33296, 49187, 49173, 49172, 49190, 32896],
    392: [49153, 49154, 49189, 49171, 33644, 49187, 49173, 49172, 49190, 32896],
    393: [49153, 49154, 49189, 49171, 33427, 33279, 32896],
    394: [49153, 49154, 49189, 49171, 33428, 33279, 32896],
    395: [49153, 49154],
    396: [49153, 49154, 33431, 33040],
    397: [49153, 49154, 33664, 32896],
    34304: [386, 34305],
    33040: [33042, 33041],
    33041: [32896],
    33042: [32896],
}

# non-elf / container diagnostics
KNOWN_CONTAINER_MAGIC = [
    (b'.rtc', 'Encrypted/obfuscated container (".rtc") - decrypt first'),
    (b'PK\x03\x04', "ZIP archive"), (b'7z\xbc\xaf\x27\x1c', "7-Zip archive"),
    (b'\x1f\x8b', "gzip stream"), (b'\x78\x9c', "zlib stream"),
    (b'\x28\xb5\x2f\xfd', "zstd stream"), (b'BZh', "bzip2 stream"),
    (b'\xfd7zXZ\x00', "xz stream"), (b'ANDROID!', "Android boot image"),
    (b'-rom1fs-', "romfs"), (b'UBI#', "UBI image")]

def _entropy(data):
    if not data:
        return 0.0
    n = len(data)
    # max() keeps an all-one-byte file at 0.0 rather than printing "-0.0000"
    return max(0.0, -sum((v / n) * math.log2(v / n) for v in collections.Counter(data).values()))

def _ascii(b):
    return ''.join(chr(x) if 32 <= x < 127 else '.' for x in b)

def diagnose_not_elf(data):
    print(c(RED, "  Not an ELF: header does not start with 7f 45 4c 46"))
    field("First 4 bytes", f"{data[:4].hex()}  ({_ascii(data[:4])!r})")
    ent = _entropy(data)
    field("File entropy", f"{ent:.4f} bits/byte", "~8.0 -> encrypted or compressed" if ent > 7.9 else "")
    for magic, desc in KNOWN_CONTAINER_MAGIC:
        if data.startswith(magic):
            field("Container detected", desc)
            break
    if b'TME' in data[:64] or b'DPR' in data[:256]:
        field("Possible TME image", "Trust Management Engine container, not an ELF hash-segment image")
    pos = data.find(ELF_MAGIC)
    if pos > 0:
        field("ELF magic found at", f"0x{pos:x}", "prepended header - re-parsing there")
        return pos
    field("ELF magic in file", "not found anywhere")
    if ent > 7.9:
        print(c(YELLOW, "  => payload is ENCRYPTED; decrypt/unpack before inspecting."))
    return None

# --- sw_id -> image name ------------------------------------------------------
# sw_id meaning is per chipset family, so these are keyed by the soc version the
# image's own metadata carries. pre-tme: sign_id/sw_id from sectools
# config/<chipset>/<chipset>_secimage.xml (86 configs, sm8350-era tree).
SW_ID_LEGACY = {
    0x00: "sbl1 / xbl / aboot", 0x01: "mba", 0x02: "modem / mcfg", 0x03: "prog_firehose / vip",
    0x04: "adsp / lpass", 0x05: "devcfg", 0x06: "sp_mcp / spss", 0x07: "tz / qsee",
    0x08: "sp_apps", 0x09: "appsbl / uefi", 0x0a: "rpm", 0x0b: "xbl_sec",
    0x0c: "qtee app - keymaster, widevine, prov", 0x0d: "wcnss", 0x0e: "venus",
    0x0f: "gss / amss", 0x10: "dolby", 0x11: "sti", 0x12: "wlan / sdi", 0x13: "acpi / vpu",
    0x14: "gfx_microcode", 0x15: "hyp / qhee", 0x16: "pmic", 0x17: "cdsp", 0x18: "slpi",
    0x1b: "efs_tar", 0x1c: "abl", 0x1d: "ipa_fw", 0x1e: "tz_tee", 0x1f: "cmnlib",
    0x20: "shrm", 0x21: "aop", 0x22: "multi_image", 0x23: "multi_image_qti",
    0x24: "qupv3 / qupfw", 0x25: "xbl_config", 0x26: "bg_fw", 0x27: "uefifv / imagefv",
    0x28: "npu", 0x2a: "face_auth / ipprotector", 0x2b: "secelf", 0x2d: "ipa_uc",
    0x2e: "cvp", 0x2f: "mlvm", 0x30: "dam_mod", 0x31: "cpucp", 0x32: "guestos",
    0x33: "dbt", 0x38: "bt_patch", 0x39: "smss", 0x3a: "tools_fv", 0x3b: "quantum_fv",
    0x3c: "quest_fv", 0x43: "usbfw", 0x44: "cdsp1", 0x45: "adsp_lite", 0x200: "dbgp"}

# tme era (hash seg v7/v8). 7 profiles agree on all but 9 of 81 ids; SW_ID_SOC
# holds the exceptions. an entry here is frozen once set - a new profile may add
# an id but never reword one, or past decodes would shift under it.
SW_ID_TME = {
    0x02: 'MPSS', 0x03: 'DEVICE-PROGRAMMER', 0x04: 'ADSP', 0x05: 'TZ-DEVCFG',
    0x06: 'MCP-OEM / MCP-QTI', 0x07: 'TZ', 0x08: 'SPU-APP-QTI / SPU-APP-OEM', 0x09: 'UEFI',
    0x0c: 'TZ-APP-OEM / TZ-APP-QTI', 0x0d: 'WCNSS', 0x0e: 'VENUS-FW', 0x12: 'WLAN-USER-PD',
    0x14: 'GPU-MICRO-CODE', 0x15: 'QHEE', 0x17: 'CDSP', 0x18: 'SLPI-SSC-SENSORS-FW',
    0x1a: 'VIP', 0x1b: 'EFS-TAR', 0x1c: 'ABL', 0x1d: 'IPA-FW', 0x1e: 'TZ-TEE', 0x1f: 'CMNLIB',
    0x20: 'SHRM', 0x21: 'AOP', 0x22: 'OEM-MISC', 0x23: 'QTI-MISC', 0x24: 'QUPV3',
    0x25: 'XBL-CONFIG', 0x27: 'UEFIFV', 0x28: 'NPU-FW', 0x2a: 'IP-PROTECTOR', 0x2b: 'SEC-ELF',
    0x2d: 'IPA-MICRO-CODE', 0x2e: 'EVA-FW', 0x2f: 'MLVM', 0x31: 'CPUCP',
    0x32: 'APPS-CPU-GUEST-OS', 0x34: 'CAMERA-FW', 0x35: 'TME-FW', 0x36: 'XBL-SC',
    0x3d: 'AOP-CONFIG', 0x3e: 'RFC', 0x40: 'MCFG', 0x41: 'XBL-SC-EXTENSION',
    0x42: 'XBL-RAM-DUMP', 0x4c: 'OEM-VM',
    0x4d: 'CPUSYS-VM', 0x51: 'Q6-MPSS-DTB', 0x52: 'Q6-CDSP-DTB', 0x53: 'Q6-ADSP-DTB',
    0x63: 'MPSS-OEM-PD', 0x64: 'CPUCP-DTB', 0x7a: 'MPSS-OEM-PD-DTB', 0x7b: 'BOOT-BLOCK',
    0x86: 'STX', 0x87: 'ADSP-USER-PD', 0x88: 'SOCCP-MISSION-MODE', 0x89: 'SOCCP-DEBUG',
    0x8a: 'SOCCP-OEM-DCD', 0x8e: 'CAMERA-FW-1', 0x91: 'PDP', 0x93: 'UEFI-DTB',
    0x94: 'TME-CONFIG', 0x95: 'XBL-AC-CONFIG', 0x96: 'TZ-AC-CONFIG', 0x97: 'HYP-AC-CONFIG',
    0x9c: 'PDP-CDB', 0x9d: 'DCP', 0x9e: 'DCP-DTB', 0x9f: 'SOCCP-DTB', 0xa1: 'TZ-QTI-CONFIG',
    0xc1: 'PVMFW', 0xc2: 'BL31', 0xc6: 'HYP-CONFIG', 0xc7: 'PMIC-PSI', 0xca: 'QECP-DEBUG',
    0xcb: 'QECP-OEM-DCD', 0xcf: 'DCB', 0xd0: 'VP-FW', 0xd8: 'VP-FW-MINI', 0x200: 'DEBUG-POLICY',
}


# chipsets whose sw_ids come from sectools config/<chipset>/<chipset>_secimage.xml
# (28 of them, frozen here so naming never needs sectools installed). they agree
# on most ids: 54 distinct ids here, with 72 per-chipset exceptions in SW_ID_SOC.
SW_ID_SECIMAGE = {
    0x00: 'xbl', 0x01: 'mba', 0x02: 'mcfg_hw / mcfg_sw / modem',
    0x03: 'prog_firehose_ddr / prog_firehouse_lite / vip', 0x04: 'adsp', 0x05: 'devcfg',
    0x06: 'sp_mcp / sp_mcp_qti', 0x07: 'tz', 0x08: 'sp_apps_qti', 0x09: 'uefi', 0x0a: 'rpm',
    0x0b: 'xbl_sec', 0x0c: '25 ids incl cppf, dhsecapp, featenabler', 0x0d: 'wcnss',
    0x0e: 'venus', 0x10: 'dolby', 0x11: 'sti', 0x12: 'wlan', 0x13: 'acpi',
    0x14: 'gfx_microcode', 0x15: 'hyp', 0x16: 'pmic', 0x17: 'cdsp', 0x18: 'slpi',
    0x1b: 'efs_tar', 0x1c: 'abl', 0x1d: 'ipa_fw', 0x1e: 'tz_tee', 0x1f: 'cmnlib / cmnlib64',
    0x20: 'shrm', 0x21: 'aop', 0x22: 'multi_image', 0x23: 'multi_image_qti', 0x24: 'qupv3',
    0x25: 'xbl_config', 0x27: 'imagefv / uefifv', 0x28: 'npu', 0x2a: 'face_auth',
    0x2b: 'secelf', 0x2d: 'ipa_uc', 0x2e: 'cvp', 0x2f: 'mlvm', 0x30: 'dam_mod', 0x31: 'cpucp',
    0x32: 'guestos', 0x38: 'bt_patch', 0x39: 'smss', 0x3a: 'tools_fv', 0x3b: 'quantum_fv',
    0x3c: 'quest_fv', 0x43: 'usbfw', 0x44: 'cdsp1', 0x45: 'adsp_lite', 0x200: 'dbgp / dbgp_dbl',
}

# chipset -> only the ids it names differently from its family table.
# key is the soc_hw_version (tme, 0xa0xx) or soc_vers (pre-tme) the image carries.
SW_ID_SOC = {
    '0x2013': {  # 9205
        0x00: 'sbl', 0x02: 'mcfg_hw / mcfg_sw / modem / modem_tiny',
        0x03: 'prog_firehose_nand / vip', 0x09: 'appsboot',
        0x0c: 'haventkn / keymaster / sampleapp32 / securemm', 0x1f: 'cmnlib',
    },
    '0x2014': {  # qcs405
        0x00: 'xbl / xbl_nand',
        0x03: 'prog_firehose_ddr / prog_firehose_nand / prog_firehouse_lite / vip',
        0x0c: '10 ids incl dhsecapp, haventkn, keymaster', 0x10: 'dolby / dolby_no_sec',
        0x1f: 'cmnlib / cmnlib64 / cmnlib64_dbl / cmnlib_dbl',
    },
    '0x2017': {  # ipq6018
        0x00: 'xbl / xbl_nand', 0x04: 'lpass_q6', 0x09: 'appsbl',
        0x0c: 'sampleapp32 / sampleapp64', 0x0d: 'wcss_q6', 0x15: 'qhee', 0x17: 'hlos',
    },
    '0x400d': { 0x00: 'wlan', 0x01: 'bdf', },  # qcn90xx
    '0x6002': {  # sdx24
       
        0x00: 'sbl1 / sbl1_hash_128b_align / sbl1_hash_64b_align / sbl1_nand / sbl1_nand_hash_128b_align',
        0x03: 'prog_firehose',
        0x0c: 'haventkn / keymaster / sampleapp32 / sampleapp64 / smpcpyap',
    },
    '0x6003': {  # sm8150
        0x06: 'sp_mcp_qti / sp_mcp_v1 / sp_mcp_v2 / spss1t / spss2t',
        0x0c: '27 ids incl cppf, dhsecapp, fingerpr', 0x2a: 'face_auth / ipprotector',
    },
    '0x6005': {  # sdm670
        0x03: 'prog_firehose_ddr / prog_firehose_lite / vip',
        0x0c: '18 ids incl cppf, dhsecapp, haventkn', 0x27: 'uefifv',
    },
    '0x6006': { 0x0c: '18 ids incl dhsecapp, haventkn, hdcp1', },  # sc8180x
    '0x6007': { 0x0c: '16 ids incl cppf, hdcp1, hdcp2p2', },  # sm6150
    '0x6008': {  # KONA / SM8250
        0x02: 'modem', 0x03: 'prog_firehose_ddr / prog_firehose_lite / vip',
        0x06: 'sp_mcp_qti / sp_mcp_v1 / sp_mcp_v2',
        0x0c: 'qtee app - 26 ids incl keymaster, widevine, storsec', 0x27: 'uefifv / imagefv',
        0x2a: 'ipprotector',
    },
    '0x6009': {  # sdm670
        0x03: 'prog_firehose_ddr / prog_firehose_lite / vip',
        0x0c: '18 ids incl cppf, dhsecapp, haventkn', 0x27: 'uefifv',
    },
    '0x600b': {  # sdx55
        0x00: 'sbl1 / sbl1_nand', 0x02: 'mcfg_hw / mcfg_sw / modem / qdsp6sw',
        0x03: 'prog_firehose',
        0x0c: 'haventkn / keymaster / sampleapp32 / sampleapp64 / smpcpyap', 0x0e: 'apps',
    },
    '0x600c': { 0x0c: '23 ids incl cppf, fingerpr, gptest', },  # sm7150
    '0x600d': { 0x0c: '28 ids incl connsec, cppf, dhsecapp', },  # fraser / saipan
    '0x600e': { 0x0c: '27 ids incl cppf, dhsecapp, featenabler', 0x0e: 'apps / venus', },  # rennell / sc7180
    '0x600f': {  # LAHAINA / SM8350
        0x02: 'modem / mcfg_hw / mcfg_sw', 0x03: 'prog_firehose_ddr / prog_firehose_lite / vip',
        0x06: 'sp_mcp_qti / sp_mcp_v1 / spss1t', 0x08: 'sp_apps_qti / sp_apps',
        0x0c: 'qtee app - 28 ids incl keymaster, widevine, storsec', 0x27: 'uefifv / imagefv',
        0x2a: 'ipprotector',
    },
    '0x6012': { 0x0c: '26 ids incl cppf, dhsecapp, featenabler', },  # bitra
    '0x6013': {  # chitwan
        0x00: 'sbl1 / sbl1_nand', 0x03: 'prog_firehose / vip',
        0x0c: 'sampleapp32 / sampleapp64 / smpcpyap', 0x0e: 'apps',
    },
    '0x6014': {  # makena
        0x06: 'sp_mcp_qti / sp_mcp_v1 / sp_mcp_v2 / spss1t', 0x08: 'sp_apps / sp_apps_qti',
        0x0c: '26 ids incl cppf, dhsecapp, featenabler', 0x2a: 'ipprotector',
    },
    '0x6016': {  # olympic
        0x03: 'prog_firehose', 0x0c: 'sampleapp32 / sampleapp64 / smpcpyap', 0x0e: 'apps',
    },
    '0x6017': { 0x2a: 'face_auth / ipprotector', },  # cedros
    '0x6018': { 0x0c: '24 ids incl cppf, dhsecapp, featenabler', },  # kodiak
    '0x9001': { 0x0c: '18 ids incl cppf, haventkn, hdcp1', },  # nicobar
    '0x9002': { 0x0c: '18 ids incl cppf, haventkn, hdcp1', },  # kamorta
    '0xa001': { 0x0c: 'TZ-APP-OEM / TZ-APP-OEM-BACKWARDS-COMPATIBLE / TZ-APP-QTI', },  # WAIPIO / SM8450
    '0xa010': {  # CLARENCE / SM4450
        0x06: 'MCP-OEM', 0x0c: 'TZ-APP-OEM / TZ-APP-OEM-BACKWARDS-COMPATIBLE / TZ-APP-QTI',
        0x0d: 'WPSS / WCNSS',
    },
    '0xa004': {  # FILLMORE / SM7450
        0x06: 'MCP-OEM', 0x0c: 'TZ-APP-OEM / TZ-APP-OEM-BACKWARDS-COMPATIBLE / TZ-APP-QTI',
        0x0d: 'WPSS / WCNSS',
    },
    '0xa005': {  # NETRANI / SM6450
        0x06: 'MCP-OEM', 0x0c: 'TZ-APP-OEM / TZ-APP-OEM-BACKWARDS-COMPATIBLE / TZ-APP-QTI',
        0x0d: 'WPSS / WCNSS',
    },
    '0xa013': { 0x0d: 'WPSS', },  # PALAWAN / SM8635, SM7675
    '0xa01b': { 0x08: 'SPU-APP-OEM / SPU-APP-QTI', },  # KAANAPALI / SM8850
}

# soc hw version -> chipset. this is the value a v7/v8 hash table segment carries
# in its qti/oem metadata, and it keys every per-soc table in this file.
SOC_NAMES = {
    '0xa001': "WAIPIO / SM8450", '0xa003': "KAILUA / SM8550",
    '0xa004': "FILLMORE / SM7450", '0xa005': "NETRANI / SM6450",
    '0xa00c': "LANAI / SM8650", '0xa010': "CLARENCE / SM4450",
    '0xa012': "PAKALA / SM8750", '0xa013': "PALAWAN / SM8635, SM7675",
    '0xa01b': "KAANAPALI / SM8850", '0xa022': "MOLOKAI / SM8845",
    '0xa023': "HAWI / SM8975", '0xa02a': "MAILI / SM8950"}

# pre-tme chipsets identify themselves with soc_vers instead, carried in a v6 hash
# table segment's metadata. from the soc_vers/<chipset> pairs in sectools
# config/*/*_secimage.xml plus cfgparser/chipset_profiles.py. several chipsets can
# share one value, so those keep both names.
SOC_VERS_NAMES = {
    '0x2013': "9205", '0x2014': "qcs405", '0x2017': "ipq6018", '0x3000': "8996",
    '0x3002': "8998", '0x3006': "sdm660", '0x3007': "sdm630", '0x4004': "6290",
    '0x400a': "6390", '0x400b': "7605", '0x400c': "6390", '0x400d': "qcn90xx",
    '0x4014': "moselle", '0x6000': "sdm845", '0x6002': "sdx24", '0x6003': "sm8150",
    '0x6004': "sdm670", '0x6005': "sdm670", '0x6006': "sc8180x", '0x6007': "sm6150",
    '0x6008': "KONA / SM8250", '0x6009': "sdm670", '0x600b': "sdx55", '0x600c': "sm7150",
    '0x600d': "fraser / saipan", '0x600e': "rennell / sc7180",
    '0x600f': "LAHAINA / SM8350", '0x6012': "bitra", '0x6013': "chitwan",
    '0x6014': "makena", '0x6016': "olympic", '0x6017': "cedros", '0x6018': "kodiak",
    '0x7001': "qtang2", '0x9001': "nicobar", '0x9002': "kamorta", '0x9003': "agatti",
    '0x9004': "mannar"}


# jtag id (msm_part) -> chipset, die revision (top nibble) masked off. same
# sectools source, incl. sibling dies it only names in a <msm_part> comment.
MSM_PART_NAMES = {
    0x0160e1: '4020', 0x03a0e1: '9x50', 0x03b0e1: '9x55', 0x0460e1: '8953 / MSM8953',
    0x04a0e1: '9607', 0x04f0e1: '8937', 0x0500e1: 'APQ8037', 0x0510e1: '8909W', 0x0560e1: '8917',
    0x05e0e1: '8998 / Msm8998', 0x0620e1: 'APQ8098', 0x0660e1: '8053lat / APQ8053',
    0x06b0e1: '8940', 0x06f0e1: '8996au', 0x07b0e1: 'sdx50m', 0x07d0e1: '9x60', 0x07f0e1: '9x65',
    0x0860e1: '8920', 0x08a0e1: '807x', 0x08b0e1: 'sdm845', 0x08c0e1: 'sdm660',
    0x0910e1: 'SDM670 / sdm670', 0x0930e1: 'SDA670', 0x0940e1: '8905 / MSM8905',
    0x0950e1: 'SM6150 / sm6150', 0x0960e1: 'SDX24 / sdx24', 0x0970e1: 'SDX24M', 0x09a0e1: 'sdm450',
    0x0a50e1: 'sm8150', 0x0a60e1: 'sm8150p', 0x0aa0e1: 'QCS605', 0x0ab0e1: '6290',
    0x0ac0e1: 'sdm630', 0x0af0e1: 'qcs405', 0x0b80e1: 'sc8180x', 0x0ba0e1: 'sdm632',
    0x0bf0e1: 'sdm439', 0x0c30e1: 'SM8250 / sm8250', 0x0ce0e1: 'SM8250', 0x0cf0e1: 'SDX55',
    0x0d30e1: '7605', 0x0d90e1: '6390', 0x0db0e1: 'SDM710', 0x0e30e1: 'qcs401', 0x0e40e1: 'qcs403',
    0x0e50e1: 'SDX55 / sdx55', 0x0e60e1: 'SM7150 / sm7150', 0x0e70e1: 'SM7150p', 0x0e80e1: 'sa8155',
    0x0e90e1: 'sa8155p', 0x0ea0e1: 'SXR1130', 0x0eb0e1: 'qcs407', 0x0ec0e1: 'SM6150p',
    0x0ed0e1: 'SXR1120', 0x0f50e1: 'SA6155', 0x1040e1: 'qcs404', 0x1060e1: 'qm215',
    0x1070e1: '9205', 0x10a0e1: 'nicobar', 0x10b0e1: 'QCN9000 / qcn90xx', 0x10c0e1: 'QCN9001',
    0x10d0e1: 'QCN9003', 0x10e0e1: 'QCN9010', 0x10f0e1: 'QCN9011', 0x1110e1: 'QCN9012',
    0x1140e1: 'QCN9013', 0x1150e1: 'QCN9002', 0x11d0e1: 'SDX24_AUTO', 0x11e0e1: 'saipan',
    0x1250e1: 'SA515M', 0x1260e1: 'ipq6018', 0x1280e1: 'FSM10055 / fsm100xx',
    0x1290e1: 'SM6150 IoT Low', 0x12a0e1: 'rennell', 0x12b0e1: 'rennell Premier',
    0x12c0e1: 'sc7180', 0x1350e1: 'Lahaina / lahaina', 0x1360e1: 'kamorta', 0x1370e1: 'kamorta P',
    0x13f0e1: 'bitra / bitra SDM or Mobile', 0x1410e1: 'bitra SDA or w/ Modem disabled',
    0x1420e1: 'Lahaina Premier', 0x1440e1: 'chitwan',
    0x1450e1: 'agatti / agatti SDM or Mobile with modem', 0x1470e1: 'moselle',
    0x1490e1: 'rennell v1.1', 0x14a0e1: 'makena / SC8280X', 0x14b0e1: 'SA8295P',
    0x14c0e1: 'SA8540P', 0x14f0e1: 'agatti SDM or Mobile without modem', 0x1530e1: 'ipq5018',
    0x1590e1: 'cedros', 0x1610e1: 'olympic', 0x1650e1: 'FSM10000', 0x1680e1: 'FSM10005',
    0x1690e1: 'FSM10010', 0x16a0e1: 'FSM10051', 0x16b0e1: 'FSM10056', 0x16e0e1: 'mannar Premier',
    0x16f0e1: 'mannar', 0x1730e1: 'kamorta IOT with modem', 0x1740e1: 'kamorta IOT APQ only',
    0x1750e1: 'nicobar IOT with modem', 0x1760e1: 'nicobar IOT APQ only',
    0x1850e1: 'aggati IOT with modem', 0x1860e1: 'aggati IOT APQ only', 0x18a0e1: 'fraser',
    0x18b0e1: 'qtang2', 0x1920e1: 'SM7325 / kodiak', 0x1930e1: 'SC7280', 0x1940e1: 'SC7295',
    # tme-era parts, from <jtag_ids> in the chipset security profile rather than
    # from secimage - the same field, just the only source that still names them.
    0x1d30e1: 'SM7450 / FILLMORE', 0x1db0e1: 'SM6450 / NETRANI',
    0x7050e1: '8916', 0x7060e1: '8016 / APQ8016', 0x8090e1: '9916', 0x80b0e1: '9955',
    0x8100e1: '806x', 0x9000e1: '8084', 0x90b0e1: '8939', 0x90c0e1: 'APQ8036',
    0x90d0e1: '8039 / APQ8039', 0x91b0e1: '8929', 0x9210e1: '9x35', 0x9400e1: '8994',
    0x9440e1: '2432', 0x9470e1: '8996', 0x94b0e1: '9055', 0x9500e1: '9x40', 0x9540e1: '9x45',
    0x9600e1: '8064 / 8909', 0x9630e1: '8092', 0x9680e1: '8009lat / APQ8009', 0x9690e1: '8992',
    0x9720e1: '8952', 0x9730e1: '9206 / 9206tx', 0x9790e1: '401x', 0x9900e1: '8976',
    0x9d00e1: '8076',
}

def msm_part_name(jtag):
    """chipset for a raw JTAG ID / msm_part, die revision masked off"""
    return MSM_PART_NAMES.get(jtag & 0x0FFFFFFF)

def hw_id_extra(hw_id):
    """what to show beside a Hardware ID: the chipset its signature binds to.
    an image signed with in_use_soc_hw_version carries 0 here and gets nothing."""
    if not hw_id:
        return ""
    nm = msm_part_name(hw_id)
    rev = hw_id >> 28
    return f"{nm}, die rev {rev}" if nm else f"jtag id not in any shipped config, die rev {rev}"

# ids seen in signed images but not in any profile here, matched by finding a
# standalone file of a known name with the same id; printed with a trailing "?"
SW_ID_GUESSED = {}

# profiles passed with --security-profile; their image_list wins over the tables
PROFILES = {}

# platform binding from an image's qti/oem metadata, replayed in the summary.
# namedtuple, not a positional tuple: v6 carries soc_vers + model id where v7/v8
# carry soc_hw_version + oem product id, and positions had crossed the labels.
ImageBinding = collections.namedtuple(
    'ImageBinding', 'authority soc_label socs oem_id oem_prod jtag serials arb oem_lc bound')
IMAGE_META = []

def soc_name(soc):
    return ((PROFILES or SOC_PROFILES).get(soc) or {}).get('name')

def soc_names(soc_hw):
    """chipset names for a metadata soc-hw-version list; an image can bind several,
    so name every one that is known rather than implying it is only the first."""
    return ", ".join(n for n in (soc_name(hexs(x).lower()) for x in soc_hw) if n)

def sw_id_name(sw_id, soc=None, ver=None):
    """image name for a sw_id: profile xml, then per-soc table, then era table."""
    if soc:
        ids = ((PROFILES or SOC_PROFILES).get(soc) or {}).get('sw_ids') or {}
        if sw_id in ids:
            return ids[sw_id]
    # pick the family table the image's own era belongs to, then fall back. a v6
    # hash segment means a pre-tme chipset; v7/v8 means a tme one.
    if ver == 6 or (soc is not None and soc in SOC_VERS_NAMES):
        order = (SW_ID_SECIMAGE, SW_ID_LEGACY, SW_ID_TME)
    elif ver in (7, 8) or (soc is not None and soc in SOC_NAMES):
        order = (SW_ID_TME, SW_ID_LEGACY, SW_ID_SECIMAGE)
    else:
        order = (SW_ID_LEGACY, SW_ID_TME, SW_ID_SECIMAGE)
    for table in order:
        if sw_id in table:
            return table[sw_id]
    if sw_id in SW_ID_GUESSED:
        return SW_ID_GUESSED[sw_id] + " ?"
    return None

# ".melf" / programmer.elf: several signed elfs end to end. a plain parse sees
# only the first stage (the unsigned pbl/sahara shim), so split before parsing.
# (p_offset, p_filesz) phdr indices, plus where e_entry/e_phoff live.
PH_LAYOUT = {1: ('<I', 28, 42, '<IIIIIIII', 1, 4, 6),
             2: ('<Q', 32, 54, '<IIQQQQQQ', 2, 5, 1)}

def elf_image_extent(data, base):
    """bytes the elf at `base` spans: header + phdr table + every segment, or None."""
    # ei_data must be little endian and ei_version 1; rejects a stray magic in data
    if (base + 52 > len(data) or data[base:base + 4] != ELF_MAGIC
            or data[base + 5] != 1 or data[base + 6] != 1):
        return None
    lay = PH_LAYOUT.get(data[base + 4])
    if lay is None:
        return None
    off_fmt, off_at, num_at, ph_fmt, i_off, i_fsz, _ = lay
    try:
        e_phoff = struct.unpack_from(off_fmt, data, base + off_at)[0]
        e_phentsize, e_phnum = struct.unpack_from('<HH', data, base + num_at)
    except (struct.error, OverflowError, ValueError):
        return None
    if not e_phnum or e_phentsize < struct.calcsize(ph_fmt):
        return None
    end = e_phoff + e_phnum * e_phentsize
    if base + end > len(data):
        return None
    for i in range(e_phnum):
        try:
            ph = struct.unpack_from(ph_fmt, data, base + e_phoff + i * e_phentsize)
        except (struct.error, OverflowError, ValueError):
            return None
        end = max(end, ph[i_off] + ph[i_fsz])
    return min(end, len(data) - base)

def split_elf_images(data, max_gap=0x10000):
    """[(offset, size)] of the elfs concatenated in `data`; one entry if it is plain."""
    images, base = [], 0
    while True:
        size = elf_image_extent(data, base)
        if not size:
            break
        images.append((base, size))
        nxt = base + size
        pos = data.find(ELF_MAGIC, nxt, nxt + max_gap + 4)
        # only 0x00/0xff alignment padding may sit between two stages
        if pos < 0 or set(data[nxt:pos]) - {0x00, 0xff}:
            break
        base = pos
    # a plain image keeps the whole file, so trailing data still counts in the summary
    return images if len(images) > 1 else [(0, len(data))]

def elf_quick_info(data, base):
    """class/machine/entry + hash table segment of one image, without printing."""
    lay = PH_LAYOUT.get(data[base + 4]) if base + 52 <= len(data) else None
    if lay is None:
        return None
    off_fmt, off_at, num_at, ph_fmt, i_off, i_fsz, i_flags = lay
    try:
        machine = struct.unpack_from('<H', data, base + 18)[0]
        e_entry = struct.unpack_from(off_fmt, data, base + 24)[0]
        e_phoff = struct.unpack_from(off_fmt, data, base + off_at)[0]
        e_phentsize, e_phnum = struct.unpack_from('<HH', data, base + num_at)
        hash_seg = None
        for i in range(e_phnum):
            ph = struct.unpack_from(ph_fmt, data, base + e_phoff + i * e_phentsize)
            if os_segment_type(ph[i_flags]) == OS_SEG_HASH and ph[i_fsz]:
                hash_seg = (ph[i_off], ph[i_fsz])
    except (struct.error, OverflowError, ValueError):
        return None
    return {'is64': data[base + 4] == 2, 'machine': machine,
            'entry': e_entry, 'phnum': e_phnum, 'hash_seg': hash_seg}

def hashseg_brief(seg):
    """(version, software id) of a hash table segment, for one-line image summaries."""
    try:
        ver = struct.unpack_from('<I', seg, 4)[0]
        if ver == 6:
            qm, om = mbn_v6_meta(seg)
            for md in (om, qm):
                if len(md) >= MBN_V6_META_SIZE:
                    return ver, struct.unpack_from('<I', md, 8)[0]
            return ver, None
        cm_off = {7: 40, 8: 56}.get(ver)
        if cm_off:
            cms = struct.unpack_from('<I', seg, 8)[0]
            if cms >= 24 and len(seg) >= cm_off + cms:
                return ver, struct.unpack_from('<I', seg, cm_off + 8)[0]
        elif ver == 3:
            return ver, struct.unpack_from('<I', seg, 0)[0]      # boot image id
    except (struct.error, OverflowError, ValueError):
        return None, None
    return ver, None

def machine_short(machine, width=11):
    name = EM.get(machine, f"0x{machine:x}")
    m = re.search(r'\((.+?)\)', name)
    name = m.group(1) if m else name
    return name if len(name) <= width else name[:width - 1] + '~'

def image_identity(data, base):
    """(hash seg version, sw_id, image name, soc) of one stage; parts may be None."""
    info = elf_quick_info(data, base)
    if info is None or not info['hash_seg']:
        return None, None, None, None
    ho, hs = info['hash_seg']
    seg = data[base + ho:base + ho + hs]
    ver, sw = hashseg_brief(seg)
    soc = _hashseg_soc(seg)
    return ver, sw, (sw_id_name(sw, soc, ver) if sw is not None else None), soc

def print_container_overview(data, images):
    section("Multi-ELF Container Layout")
    print(f"  {'Idx':<5}{'Offset':<12}{'Size':<12}{'Machine':<15}{'Entry':<14}"
          f"{'PHs':<5}{'Sig':<5}{'SW ID':<8}{'Image'}")
    print(f"  {'-'*104}")
    socs = set()
    for i, (base, size) in enumerate(images):
        info = elf_quick_info(data, base)
        if info is None:
            print(f"  {i:<5}{hexs(base):<12}{hexs(size):<12}{c(RED, 'unparsable elf header')}")
            continue
        ver, sw, name, soc = image_identity(data, base)
        socs.add(soc)
        mach = f"{machine_short(info['machine'], 11)}/{'64' if info['is64'] else '32'}"
        print(f"  {i:<5}{hexs(base):<12}{hexs(size):<12}{mach:<15}{hexs(info['entry']):<14}"
              f"{info['phnum']:<5}{('v%d' % ver if ver is not None else '-'):<5}"
              f"{(hexs(sw) if sw is not None else '-'):<8}"
              f"{c(GREEN, name) if name else (DIM + 'unsigned stub' + RESET if ver is None else '-')}")
    chip = ", ".join(sorted(f"{s} ({soc_name(s)})" for s in socs if s and soc_name(s)))
    print(f"\n  {DIM}every entry is a complete, separately signed image; each is "
          f"inspected below{RESET}")
    if chip:
        print(f"  {DIM}image names resolved for soc hw version {chip}{RESET}")

def parse_elf(data, verbose, _base=0):
    section("ELF Header")
    if data[:4] != ELF_MAGIC:
        off = diagnose_not_elf(data)
        if off is not None:
            return parse_elf(data[off:], verbose, _base + off)
        return None, []

    if len(data) < 16:
        print(c(RED, f"  Truncated: only {len(data)} bytes, an ELF identification"
                     f" block is 16."))
        return None, []
    is64 = data[4] == 2
    if len(data) < (64 if is64 else 52):
        field("Magic", ' '.join(f'{b:02x}' for b in data[:16]))
        print(c(RED, f"  Truncated: an {'ELF64' if is64 else 'ELF32'} header needs "
                     f"{64 if is64 else 52} bytes, file has {len(data)}."))
        return None, []
    field("Magic", ' '.join(f'{b:02x}' for b in data[:16]))
    field("Class", "ELF64" if is64 else "ELF32")
    field("Data", "2's complement, little endian" if data[5] == 1 else "2's complement, big endian")
    field("Version", f"{data[6]} (current)" if data[6] == 1 else data[6])
    field("OS/ABI", "UNIX - System V" if data[7] == 0 else f"0x{data[7]:x}")
    field("ABI Version", data[8])
    e_type, machine = struct.unpack_from('<HH', data, 16)
    e_version = struct.unpack_from('<I', data, 20)[0]
    field("Type", ELF_TYPE.get(e_type, f"0x{e_type:x}"))
    field("Machine", f"{EM.get(machine, 'Unknown')}  (0x{machine:02x})")
    field("Version", f"0x{e_version:x}")

    if is64:
        e_entry, e_phoff, e_shoff, e_flags = struct.unpack_from('<QQQI', data, 24)
        e_ehsize, e_phentsize, e_phnum, _, e_shnum, _ = struct.unpack_from('<HHHHHH', data, 52)
    else:
        e_entry, e_phoff, e_shoff, e_flags = struct.unpack_from('<IIII', data, 24)
        e_ehsize, e_phentsize, e_phnum, _, e_shnum, _ = struct.unpack_from('<HHHHHH', data, 40)
    field("Entry point address", f"0x{e_entry:08x}")
    field("Start of program headers", f"{e_phoff} (bytes into file)")
    field("Start of section headers", f"{e_shoff} (bytes into file)")
    field("Flags", f"0x{e_flags:x}")
    field("Size of this header", f"{e_ehsize} (bytes)")
    field("Size of program headers", f"{e_phentsize} (bytes)")
    field("Number of program headers", e_phnum)
    field("Number of section headers", e_shnum)

    w = 16 if is64 else 8
    hx = lambda v: f"0x{v:0{w}x}"
    section("Program Headers")
    print(f"  {'Idx':<4}{'Type':<8}{'Offset':<{w+4}}{'VirtAddr':<{w+4}}{'FileSize':<{w+4}}"
          f"{'MemSize':<{w+4}}{'Flg':<5}{'Align':<{w+4}}{'OS Segment Type'}")
    print(f"  {'-'*110}")
    segments, hash_phdr = [], None
    phsz = 56 if is64 else 32
    if e_phentsize < phsz:
        print(c(RED, f"  Program header size {e_phentsize} is below the {phsz} bytes"
                     f" an {'ELF64' if is64 else 'ELF32'} entry needs; not decoding them."))
        e_phnum = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + phsz > len(data):
            print(c(RED, f"  Truncated: program header {i} at 0x{off:x} runs past"
                         f" end of file (0x{len(data):x})."))
            break
        if is64:
            p_type, p_flags, p_off, p_va, p_pa, p_fsz, p_msz, p_al = struct.unpack_from('<IIQQQQQQ', data, off)
        else:
            p_type, p_off, p_va, p_pa, p_fsz, p_msz, p_flags, p_al = struct.unpack_from('<IIIIIIII', data, off)
        rwe = ('R' if p_flags & 4 else '-') + ('W' if p_flags & 2 else '-') + ('E' if p_flags & 1 else '-')
        ts = PT.get(p_type, f"0x{p_type:x}")
        print(f"  {i:<4}{ts:<8}{hx(p_off):<{w+4}}{hx(p_va):<{w+4}}{hx(p_fsz):<{w+4}}"
              f"{hx(p_msz):<{w+4}}{rwe:<5}{hx(p_al):<{w+4}}{os_segment_type_str(p_flags)}")
        seg = {'offset': p_off, 'filesz': p_fsz, 'os_type': os_segment_type(p_flags)}
        segments.append(seg)
        if seg['os_type'] == OS_SEG_HASH and p_fsz:
            hash_phdr = seg
    # `base` is where the elf actually starts: a container can prepend bytes, and
    # every p_offset below is relative to the elf, not to the file
    return {'is64': is64, 'hash_phdr': hash_phdr, 'base': _base}, segments

# openssl cert helpers
_cert_cache = {}
OPENSSL_SIGALG = {
    'ecdsa-with-sha384': ('ECDSA', 'SHA384'), 'ecdsa-with-sha256': ('ECDSA', 'SHA256'),
    'ecdsa-with-sha512': ('ECDSA', 'SHA512'), 'sha256withrsaencryption': ('RSA', 'SHA256'),
    'sha384withrsaencryption': ('RSA', 'SHA384'), 'sha512withrsaencryption': ('RSA', 'SHA512'),
    'sha1withrsaencryption': ('RSA', 'SHA1')}

def _unlink(path):
    try:
        if path:
            os.unlink(path)
    except OSError:
        pass

def _openssl_text(der):
    key = hashlib.sha256(der).hexdigest()
    if key in _cert_cache:
        return _cert_cache[key]
    out, tmp = None, None
    try:
        with tempfile.NamedTemporaryFile(suffix='.der', delete=False) as f:
            f.write(der); tmp = f.name
        r = subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', tmp, '-text', '-noout'],
                           capture_output=True, text=True, timeout=8)
        out = r.stdout if r.returncode == 0 else None
    except Exception:
        out = None
    finally:
        _unlink(tmp)          # a timeout used to leave the file behind
    _cert_cache[key] = out
    return out

def cert_details(der):
    txt = _openssl_text(der)
    d = {'subject': None, 'issuer': None, 'not_before': None, 'not_after': None, 'sig_alg': None,
         'hash_alg': None, 'algorithm': None, 'curve': None, 'key_size': None, 'exponent': None,
         'padding': None, 'eku': None, 'ou': []}
    if not txt:
        return d
    for line in txt.splitlines():
        s = line.strip()
        if s.startswith('Subject:'):
            d['subject'] = s[8:].strip()
        elif s.startswith('Issuer:'):
            d['issuer'] = s[7:].strip()
        elif s.startswith('Not Before:'):
            d['not_before'] = s[11:].strip()
        elif s.startswith('Not After'):
            d['not_after'] = s.split(':', 1)[1].strip()
        elif s.startswith('Signature Algorithm:') and not d['sig_alg']:
            d['sig_alg'] = s.split(':', 1)[1].strip()
        elif 'Public-Key:' in s:                     # libressl: "RSA Public-Key: (2048 bit)"
            m = re.search(r'\((\d+) bit\)', s)
            if m:
                d['key_size'] = int(m.group(1))
        elif s.startswith('ASN1 OID:'):
            d['curve'] = s.split(':', 1)[1].strip()
        elif s.startswith('Exponent:'):
            m = re.search(r'(\d+)', s)
            if m:
                d['exponent'] = int(m.group(1))
        elif 'Code Signing' in s:
            d['eku'] = 'Code Signing'
    ah = OPENSSL_SIGALG.get((d['sig_alg'] or '').lower())
    if ah:
        d['algorithm'], d['hash_alg'] = ah
        if d['algorithm'] == 'RSA':
            d['padding'] = 'PKCS'
    # v3 secboot binds via attest-cert OU fields "NN <hex> NAME"
    if d['subject']:
        for fld in re.split(r',\s*(?=[A-Za-z]+\s*=)', d['subject']):
            m = re.match(r'OU\s*=\s*([0-9A-Fa-f]{2})\s+([0-9A-Fa-f ]+?)\s+([A-Za-z0-9_]+)\s*$', fld.strip())
            if m:
                d['ou'].append((m.group(3), m.group(2).replace(' ', '').lower()))
    return d

def parse_certs(region):
    certs = []
    for m in re.finditer(b'\x30\x82', region):
        off = m.start()
        if off + 4 > len(region):
            continue
        clen = struct.unpack_from('>H', region, off + 2)[0] + 4
        if not (100 < clen <= 8192) or off + clen > len(region):
            continue
        der = bytes(region[off:off + clen])
        det = cert_details(der)
        if det['subject'] or det['issuer']:
            certs.append({'offset': off, 'der': der, 'info': det})
    seen, uniq = set(), []
    for x in certs:
        h = hashlib.sha256(x['der']).hexdigest()
        if h not in seen:
            seen.add(h); uniq.append(x)
    return uniq

def classify_chain(certs):
    roots = [x for x in certs if x['info']['subject'] and x['info']['subject'] == x['info']['issuer']]
    root = roots[0] if roots else None
    issuers = {y['info']['issuer'] for y in certs}
    leaves = [x for x in certs if x['info']['subject'] not in issuers]
    attest = leaves[0] if leaves else None
    cas = [x for x in certs if x is not root and x is not attest]
    return attest, cas, root

# signature r/s (ecdsa der)
def _der_len(b, i):
    n = b[i]; i += 1
    if n < 0x80:
        return n, i
    k = n & 0x7f
    return int.from_bytes(b[i:i + k], 'big'), i + k

def cert_signature_bytes(der):
    # x509 = SEQ{ tbs, sigAlg, sigValue BITSTRING }; return sigValue content
    try:
        if der[0] != 0x30:
            return None
        _, i = _der_len(der, 1)
        tl, j = _der_len(der, i + 1); i = j + tl
        al, j = _der_len(der, i + 1); i = j + al
        if der[i] != 0x03:
            return None
        bl, j = _der_len(der, i + 1)
        return bytes(der[j + 1:j + bl])
    except Exception:
        return None

def extract_rs(sig):
    try:
        if sig[0] != 0x30:
            return None
        i = 2 if sig[1] < 0x80 else 2 + (sig[1] - 0x80)
        if sig[i] != 0x02:
            return None
        rlen = sig[i + 1]; r = sig[i + 2:i + 2 + rlen]; j = i + 2 + rlen
        if sig[j] != 0x02:
            return None
        slen = sig[j + 1]; s = sig[j + 2:j + 2 + slen]
        return rlen, r.lstrip(b'\x00'), slen, s.lstrip(b'\x00')
    except Exception:
        return None

def sig_properties(sig_bytes, attest_info):
    if attest_info.get('algorithm'):
        field("Algorithm", attest_info['algorithm'])
    if attest_info.get('hash_alg'):
        field("Hash Algorithm", attest_info['hash_alg'])
    if attest_info.get('curve'):
        field("Curve", attest_info['curve'])
    rs = extract_rs(bytes(sig_bytes))
    if rs:
        rlen, r, slen, s = rs
        field("R Size", f"{rlen} (bytes)"); field("S Size", f"{slen} (bytes)")
        field("R", "0x" + r.hex()); field("S", "0x" + s.hex())
    if attest_info.get('key_size'):
        field("Key Size", attest_info['key_size'])
    if attest_info.get('exponent') is not None:
        field("Exponent", attest_info['exponent'])
    if attest_info.get('padding'):
        field("Padding", attest_info['padding'])

def cert_role_properties(cert):
    info = cert['info']
    if info.get('eku'):
        field("Extended Key Usage", info['eku'])
    if info.get('algorithm'):
        field("Signature Algorithm", info['algorithm'])
    if info.get('hash_alg'):
        field("Hash Algorithm", info['hash_alg'])
    if info.get('curve'):
        field("Curve", info['curve'])
    if info.get('algorithm') == 'ECDSA':                # cert's own signature r/s
        rs = extract_rs(cert_signature_bytes(cert['der']) or b'')
        if rs:
            rlen, r, slen, s = rs
            field("R Size", f"{rlen} (bytes)"); field("S Size", f"{slen} (bytes)")
            field("R", "0x" + r.hex()); field("S", "0x" + s.hex())
    if info.get('key_size'):
        field("Key Size", info['key_size'])
    if info.get('exponent') is not None:
        field("Exponent", info['exponent'])
    if info.get('padding'):
        field("Padding", info['padding'])

# metadata
def print_common_metadata(cm, soc=None, ver=None):
    if len(cm) < 24:
        return None
    maj, minr, sw_id, sec_sw_id, alg, mrt = struct.unpack_from('<IIIIII', cm, 0)
    section("Common Metadata")
    field("Major Version", maj); field("Minor Version", minr)
    field("Software ID", hexs(sw_id), sw_id_name(sw_id, soc, ver) or "")
    field("Secondary Software ID", hexs(sec_sw_id))
    field("Hash Table Algorithm", HASH_TABLE_ALGO.get(alg, (hexs(alg), 0))[0])
    field("Measurement Register Target", MEASUREMENT_TARGET.get(mrt, hexs(mrt)))
    return HASH_TABLE_ALGO.get(alg, ("Unknown", 48))

def print_authority_metadata(md, title):
    if len(md) < 224:
        return
    fmt = '<' + 'IIII' + 'I' * NUM_SOC_HW_VERS + 'II' + 'Q' * NUM_SERIALS + 'IIIII' + '64s' + 'I'
    v = struct.unpack_from(fmt, md, 0)
    maj, minr, arb, mrc = v[0], v[1], v[2], v[3]
    soc_hw = [x for x in v[4:4 + NUM_SOC_HW_VERS] if x]
    seg_or_feat = v[4 + NUM_SOC_HW_VERS]
    jtag = v[5 + NUM_SOC_HW_VERS]
    serials = [x for x in v[6 + NUM_SOC_HW_VERS:6 + NUM_SOC_HW_VERS + NUM_SERIALS] if x]
    b = 6 + NUM_SOC_HW_VERS + NUM_SERIALS
    oem_id, oem_prod, soc_lc, oem_lc, rch_algo = v[b:b + 5]
    rch, flags = v[b + 5], v[b + 6]
    is_v3meta = (maj == 3)

    section(title)
    field("Major Version", maj); field("Minor Version", minr)
    field("Anti-Rollback Version", hexs(arb)); field("Root Certificate Index", mrc)
    if soc_hw:
        field("SoC Hardware Version" if len(soc_hw) == 1 else "SoC Hardware Versions",
              " and ".join(hexs(x) for x in soc_hw), soc_names(soc_hw))
    field("Product Segment ID" if is_v3meta else "SoC Feature ID", hexs(seg_or_feat))
    field("JTAG ID", hexs(jtag))
    if serials:
        field("Serial Number" if len(serials) == 1 else "Serial Numbers",
              " and ".join(hexs(x) for x in serials))
    field("OEM ID", hexs(oem_id)); field("OEM Product ID", hexs(oem_prod))
    field("OEM Lifecycle State", OEM_LIFECYCLE.get(oem_lc, hexs(oem_lc)))
    field("OEM Root Certificate Hash Algorithm", OEM_RCH_ALGO.get(rch_algo, hexs(rch_algo)))
    if rch_algo in (2, 3, 5):
        sz = {2: 32, 3: 48, 5: 64}[rch_algo]
        field("OEM Root Certificate Hash", "0x" + rch[64 - sz:].hex())
    bound = []
    for mask, label, is_debug in META_FLAGS:
        if mask == 12:
            label = "Bound to Product Segment ID" if is_v3meta else "Bound to SoC Feature ID"
        val = _flag(flags, mask)
        if is_debug:
            field("JTAG Debug", DEBUG_DESC.get(val, hexs(val)))
        else:
            field(label, FALSE_TRUE.get(val, hexs(val)))
            if val == 2 and label.startswith("Bound to "):
                bound.append(label[len("Bound to "):])
    IMAGE_META.append(ImageBinding(
        title.split()[0], "SoC Hardware Version", tuple(soc_hw), oem_id, oem_prod, jtag,
        tuple(serials), arb, oem_lc, tuple(bound)))

# hash table segment - version 7 (ecdsa / metadata)
def parse_v7(seg, ctx=None):
    _res, ver, cms, qms, oms, hts, qss, qcs, oss, ocs = struct.unpack_from('<IIIIIIIIII', seg, 0)
    section("Hash Table Segment Header")
    field("Version", ver)
    field("Common Metadata Size", f"{cms} (bytes)")
    field("QTI Metadata Size", f"{qms} (bytes)")
    field("OEM Metadata Size", f"{oms} (bytes)")
    field("Hash Table Size", f"{hts} (bytes)")
    field("QTI Signature Size", f"{qss} (bytes)")
    field("QTI Certificate Chain Size", f"{qcs} (bytes)")
    field("OEM Signature Size", f"{oss} (bytes)")
    field("OEM Certificate Chain Size", f"{ocs} (bytes)")

    o = 40
    cm = seg[o:o + cms]; o += cms
    qm = seg[o:o + qms]; o += qms
    om = seg[o:o + oms]; o += oms
    ht = seg[o:o + hts]; o += hts
    qsig = seg[o:o + qss]; o += qss
    qcert = seg[o:o + qcs]; o += qcs
    osig = seg[o:o + oss]; o += oss
    ocert = seg[o:o + ocs]; o += ocs
    padding = seg[o:]

    algo = print_common_metadata(cm, _hashseg_soc(seg), ver) or ("SHA384", 48)
    if qms:
        print_authority_metadata(qm, "QTI Metadata")
    if oms:
        print_authority_metadata(om, "OEM Metadata")

    entry_sz = algo[1] or 48
    print_hash_entries(ht, entry_sz, ctx)

    roots = []
    for auth, sig, cert in (("QTI", qsig, qcert), ("OEM", osig, ocert)):
        if sig or cert:
            roots.append(print_authority_signing(auth, sig, cert))

    section("Hash Table Segment Properties")
    field("Hash Table Entry Size", f"{entry_sz} (bytes)")
    qd, od = v7_data_to_sign(seg, 'QTI'), v7_data_to_sign(seg, 'OEM')
    field("Hash of QTI Data (SHA256)", "0x" + hashlib.sha256(qd).hexdigest())
    field("Hash of QTI Data (SHA384)", "0x" + hashlib.sha384(qd).hexdigest())
    field("Hash of OEM Data (SHA256)", "0x" + hashlib.sha256(od).hexdigest())
    field("Hash of OEM Data (SHA384)", "0x" + hashlib.sha384(od).hexdigest())
    field("Padding", f"{len(padding)} (bytes)")
    return [r for r in roots if r]

def v7_data_to_sign(seg, authority):
    # sectools get_data_to_sign: zero the other authority's sig/cert sizes, mask
    # (zero) the other authority's metadata, then header + hash_table.
    _res, ver, cms, qms, oms, hts, qss, qcs, oss, ocs = struct.unpack_from('<IIIIIIIIII', seg, 0)
    o = 40
    cm = bytes(seg[o:o + cms]); o += cms
    qm = bytes(seg[o:o + qms]); o += qms
    om = bytes(seg[o:o + oms]); o += oms
    ht = bytes(seg[o:o + hts])
    h = bytearray(seg[0:40])
    if authority == 'QTI':
        struct.pack_into('<II', h, 0x20, 0, 0)       # oem sig/cert size -> 0
        om = b'\x00' * oms
    else:
        struct.pack_into('<II', h, 0x18, 0, 0)       # qti sig/cert size -> 0
        qm = b'\x00' * qms
    return bytes(h) + cm + qm + om + ht

# hash table segment - version 3 (rsa / cert-ou binding)
def parse_v3(seg, ctx=None):
    (boot_id, ver, reserved, dest_ptr, image_size, hts,
     oem_sig_ptr, oem_sig_size, oem_cert_ptr, oem_cert_size) = struct.unpack_from('<IIIIIIIIII', seg, 0)
    section("Hash Table Segment Header")
    field("Boot Image ID", hexs(boot_id)); field("Version", ver)
    field("Image Destination Pointer", f"0x{dest_ptr:08x}")
    field("Image Size", f"{image_size} (Size of data following Hash Table Segment Header)")
    field("Hash Table Size", f"{hts} (bytes)")
    field("OEM Signature Pointer", f"0x{oem_sig_ptr:08x}")
    field("OEM Signature Size", f"{oem_sig_size} (bytes)")
    field("OEM Certificate Chain Pointer", f"0x{oem_cert_ptr:08x}")
    field("OEM Certificate Chain Size", f"{oem_cert_size} (bytes)")

    o = 40
    ht = seg[o:o + hts]; o += hts
    osig = seg[o:o + oem_sig_size]; o += oem_sig_size
    ocert = seg[o:o + oem_cert_size]

    entry_sz = hash_entry_size(hts, _nph(ctx))
    print_hash_entries(ht, entry_sz, ctx)

    roots = []
    if oem_sig_size or oem_cert_size:
        roots.append(print_authority_signing("OEM", osig, ocert, show_ou=True))

    section("Hash Table Segment Properties")
    field("Hash Table Algorithm", "SHA256" if entry_sz == 32 else "SHA384")
    field("Hash Table Entry Size", f"{entry_sz} (bytes)")
    qd, od = v3_data_to_sign(seg, 'QTI', hts), v3_data_to_sign(seg, 'OEM', hts)
    field("Hash of QTI Data (SHA256)", "0x" + hashlib.sha256(qd).hexdigest())
    field("Hash of QTI Data (SHA384)", "0x" + hashlib.sha384(qd).hexdigest())
    field("Hash of OEM Data (SHA256)", "0x" + hashlib.sha256(od).hexdigest())
    field("Hash of OEM Data (SHA384)", "0x" + hashlib.sha384(od).hexdigest())
    return [r for r in roots if r]

def v3_data_to_sign(seg, authority, hts):
    boot_id, ver, reserved, dest_ptr, image_size, hts0, sptr, ssz, cptr, csz = struct.unpack_from('<IIIIIIIIII', seg, 0)
    ht = bytes(seg[40:40 + hts])
    m = 0xFFFFFFFF
    if authority == 'QTI':
        ssz = csz = 0
    sptr = (dest_ptr + hts) & m
    cptr = (dest_ptr + hts + ssz) & m
    h = struct.pack('<IIIIIIIIII', boot_id, ver, reserved, dest_ptr, image_size, hts, sptr, ssz, cptr, csz)
    return h + ht

# hash table segment - version 8 (v7 metadata + dual signatures per authority)
def parse_v8(seg, ctx=None):
    h = struct.unpack_from('<IIIIIIIIIIIIII', seg, 0)
    _res, ver, cms, qms, oms, hts, qs1, qc1, qs2, qc2, os1, oc1, os2, oc2 = h
    section("Hash Table Segment Header")
    field("Version", ver)
    field("Common Metadata Size", f"{cms} (bytes)")
    field("QTI Metadata Size", f"{qms} (bytes)")
    field("OEM Metadata Size", f"{oms} (bytes)")
    field("Hash Table Size", f"{hts} (bytes)")
    field("QTI Signature 1 Size", f"{qs1} (bytes)")
    field("QTI Certificate Chain 1 Size", f"{qc1} (bytes)")
    field("QTI Signature 2 Size", f"{qs2} (bytes)")
    field("QTI Certificate Chain 2 Size", f"{qc2} (bytes)")
    field("OEM Signature 1 Size", f"{os1} (bytes)")
    field("OEM Certificate Chain 1 Size", f"{oc1} (bytes)")
    field("OEM Signature 2 Size", f"{os2} (bytes)")
    field("OEM Certificate Chain 2 Size", f"{oc2} (bytes)")
    o = 56
    cm = seg[o:o + cms]; o += cms
    qm = seg[o:o + qms]; o += qms
    om = seg[o:o + oms]; o += oms
    ht = seg[o:o + hts]; o += hts
    regions = []
    for lbl, ssz, csz in (("QTI 1", qs1, qc1), ("QTI 2", qs2, qc2), ("OEM 1", os1, oc1), ("OEM 2", os2, oc2)):
        sig = seg[o:o + ssz]; o += ssz
        cert = seg[o:o + csz]; o += csz
        regions.append((lbl, sig, cert))
    algo = print_common_metadata(cm, _hashseg_soc(seg), ver) or ("SHA384", 48)
    if qms:
        print_authority_metadata(qm, "QTI Metadata")
    if oms:
        print_authority_metadata(om, "OEM Metadata")
    print_hash_entries(ht, algo[1] or 48, ctx)
    roots = []
    for lbl, sig, cert in regions:
        if sig or cert:
            roots.append(print_authority_signing(lbl, sig, cert))
    return [r for r in roots if r]

# hash table segment - version 5 (dual authority, no metadata)
def parse_v5(seg, ctx=None):
    _res, ver, qss, qcs, image_size, hts, _r4, oss, _r5, ocs = struct.unpack_from('<IIIIIIIIII', seg, 0)
    section("Hash Table Segment Header")
    field("Version", ver)
    field("Image Size", f"{image_size} (Size of data following Hash Table Segment Header)")
    field("Hash Table Size", f"{hts} (bytes)")
    field("QTI Signature Size", f"{qss} (bytes)")
    field("QTI Certificate Chain Size", f"{qcs} (bytes)")
    field("OEM Signature Size", f"{oss} (bytes)")
    field("OEM Certificate Chain Size", f"{ocs} (bytes)")
    o = 40
    ht = seg[o:o + hts]; o += hts
    qsig = seg[o:o + qss]; o += qss
    qcert = seg[o:o + qcs]; o += qcs
    osig = seg[o:o + oss]; o += oss
    ocert = seg[o:o + ocs]; o += ocs
    entry_sz = hash_entry_size(hts, _nph(ctx))
    print_hash_entries(ht, entry_sz, ctx)
    roots = []
    for lbl, sig, cert in (("QTI", qsig, qcert), ("OEM", osig, ocert)):
        if sig or cert:
            roots.append(print_authority_signing(lbl, sig, cert))
    return [r for r in roots if r]

# v6 metadata = METADATA_0_0 from sectools parsegen/mbn/versions/v6/headers.py:
# major, minor, sw_id, hw_id, oem_id, model_id, app_id, flags, then the arrays.
# 8*4 + 12*4 + 8*4 + 2*4 = 120, the size these images actually carry.
MBN_V6_META = '<' + 'I' * 8 + 'I' * NUM_SOC_HW_VERS + 'I' * NUM_SERIALS + 'II'
MBN_V6_META_SIZE = struct.calcsize(MBN_V6_META)
assert MBN_V6_META_SIZE == 120, MBN_V6_META_SIZE
_V6_SOC, _V6_SER = 8, 8 + NUM_SOC_HW_VERS

# (bit position, width, name) - FLAGS_1_O from the same header
MBN_V6_FLAGS = [(0, 1, "ROT Enabled"), (1, 1, "In Use SoC HW Version"),
                (2, 1, "Use Serial Number In Signing"), (3, 1, "OEM ID Independent"),
                (4, 2, "Root Revoke Activate Enable"), (6, 2, "UIE Key Switch Enable"),
                (8, 2, "Debug"), (10, 1, "In Use HW ID"), (11, 1, "Model ID Independent")]

def mbn_v6_meta(seg):
    """(qti metadata, oem metadata) of a v6 hash table segment, empty if truncated."""
    if len(seg) < 48:
        return b'', b''
    qms, oms = struct.unpack_from('<II', seg, 40)
    return seg[48:48 + qms], seg[48 + qms:48 + qms + oms]

def v6_meta_soc(md):
    """soc_vers of a v6 metadata blob as the '0x6008' style key the tables use."""
    if len(md) < MBN_V6_META_SIZE:
        return None
    v = struct.unpack_from(MBN_V6_META, md, 0)
    socs = [x for x in v[_V6_SOC:_V6_SOC + NUM_SOC_HW_VERS] if x]
    return hexs(socs[0]).lower() if socs else None

def print_v6_metadata(md, title):
    if len(md) < MBN_V6_META_SIZE:
        return None
    v = struct.unpack_from(MBN_V6_META, md, 0)
    maj, minr, sw_id, hw_id, oem_id, model_id, app_id, flags = v[:8]
    socs = [x for x in v[_V6_SOC:_V6_SOC + NUM_SOC_HW_VERS] if x]
    serials = [x for x in v[_V6_SER:_V6_SER + NUM_SERIALS] if x]
    mrc, arb = v[-2], v[-1]
    soc = hexs(socs[0]).lower() if socs else None

    section(title)
    field("Major Version", maj); field("Minor Version", minr)
    field("Software ID", hexs(sw_id), sw_id_name(sw_id, soc, 6) or "")
    field("Hardware ID", hexs(hw_id), hw_id_extra(hw_id))
    field("OEM ID", hexs(oem_id)); field("Model ID", hexs(model_id))
    field("App ID", hexs(app_id))
    if socs:
        field("SoC Version" if len(socs) == 1 else "SoC Versions",
              " and ".join(hexs(x) for x in socs), soc_names(socs))
    if serials:
        field("Serial Number" if len(serials) == 1 else "Serial Numbers",
              " and ".join(hexs(x) for x in serials))
    field("Root Certificate Index", mrc)
    field("Anti-Rollback Version", hexs(arb))
    for pos, width, label in MBN_V6_FLAGS:
        val = (flags >> pos) & ((1 << width) - 1)
        # v6 flags are plain bits, not v7's 2-bit FALSE=1/TRUE=2 encoding
        field(label, ("True" if val else "False") if width == 1 else hexs(val))
    # v6 has no oem product id, so that slot stays empty rather than borrowing model_id
    IMAGE_META.append(ImageBinding(
        title.split()[0], "SoC Version", tuple(socs), oem_id, None, 0,
        tuple(serials), arb, None,
        tuple(l for pos, w, l in MBN_V6_FLAGS
              if w == 1 and (flags >> pos) & 1 and l.startswith("In Use "))))
    return sw_id

# hash table segment - version 6 (v5 layout + qti/oem metadata sizes)
def parse_v6(seg, ctx=None):
    (_res, ver, qss, qcs, image_size, hts, _r4, oss, _r5, ocs,
     qms, oms) = struct.unpack_from('<IIIIIIIIIIII', seg, 0)
    section("Hash Table Segment Header")
    field("Version", ver)
    field("Image Size", f"{image_size} (Size of data following Hash Table Segment Header)")
    field("Hash Table Size", f"{hts} (bytes)")
    field("QTI Metadata Size", f"{qms} (bytes)")
    field("OEM Metadata Size", f"{oms} (bytes)")
    field("QTI Signature Size", f"{qss} (bytes)")
    field("QTI Certificate Chain Size", f"{qcs} (bytes)")
    field("OEM Signature Size", f"{oss} (bytes)")
    field("OEM Certificate Chain Size", f"{ocs} (bytes)")
    qm, om = mbn_v6_meta(seg)
    if qms:
        print_v6_metadata(qm, "QTI Metadata")
    if oms:
        print_v6_metadata(om, "OEM Metadata")
    o = 48 + qms + oms
    ht = seg[o:o + hts]; o += hts
    qsig = seg[o:o + qss]; o += qss
    qcert = seg[o:o + qcs]; o += qcs
    osig = seg[o:o + oss]; o += oss
    ocert = seg[o:o + ocs]; o += ocs
    print_hash_entries(ht, hash_entry_size(hts, _nph(ctx)), ctx)
    roots = []
    for lbl, sig, cert in (("QTI", qsig, qcert), ("OEM", osig, ocert)):
        if sig or cert:
            roots.append(print_authority_signing(lbl, sig, cert))
    return [r for r in roots if r]

def _nph(ctx):
    return len(ctx.segments) if ctx else 0

def hash_entry_size(hts, n_phdr):
    """v3/v5/v6 carry no hash algorithm field, so the entry size has to be inferred.
    a signed image holds exactly one hash entry per program header - true for all
    486 images this was checked against - which settles hts values divisible by
    both 32 and 48. only if that does not hold does it fall back to the size."""
    for sz in (48, 32, 64):
        if hts and n_phdr and hts % sz == 0 and hts // sz == n_phdr:
            return sz
    return 48 if hts and hts % 48 == 0 else 32

# what the tool was given to work with, so the hash table can be checked against
# the segments it covers without every parser having to carry them separately
ImageCtx = collections.namedtuple('ImageCtx', 'data segments')

HASH_FUNC = {32: hashlib.sha256, 48: hashlib.sha384, 64: hashlib.sha512}

def verify_hash_entry(entry, seg, body, algo):
    """(verdict, recomputed) for one hash table entry against the segment it covers.
    entry i covers program header i. an all-zero entry is how a signed image marks
    a segment that is not hashed: the hash segment itself (it cannot hash itself)
    and any segment with no file content - measured on 585 signed images, both are
    zero-filled without exception."""
    if seg['os_type'] == OS_SEG_HASH or not seg['filesz']:
        return ('PASS' if entry == b'\x00' * len(entry) else 'UNEXPECTED'), None
    got = algo(body).digest()
    return ('PASS' if got == entry else 'FAIL'), got

def print_hash_entries(ht, entry_sz, ctx=None):
    section("Hash Table Entries")
    n = len(ht) // entry_sz if entry_sz else 0
    algo = HASH_FUNC.get(entry_sz)
    name = {32: 'SHA256', 48: 'SHA384', 64: 'SHA512'}.get(entry_sz, f'{entry_sz * 8}-bit')
    field("Hash Algorithm", name, f"{entry_sz}-byte entries")
    field("Entries", n, "one per program header" if ctx and n == len(ctx.segments) else "")

    segs = list(ctx.segments) if ctx else []
    if algo is None or n != len(segs):
        # without a one-to-one mapping a check would be guesswork, so just list them
        if segs:
            print(c(YELLOW, f"  {n} entries vs {len(segs)} program headers - not verified"))
        print(f"\n  {'Idx':<6} Hash\n  {'-'*80}")
        for i in range(n):
            print(f"  {i:<6} 0x{ht[i * entry_sz:(i + 1) * entry_sz].hex()}")
        return

    print(f"\n  {'Idx':<5}{'Seg':<6}{'Result':<8}Hash   {DIM}{RESET}")
    print(f"  {'-'*100}")
    tally = collections.Counter()
    for i, s in enumerate(segs):
        entry = ht[i * entry_sz:(i + 1) * entry_sz]
        body = ctx.data[s['offset']:s['offset'] + s['filesz']]
        verdict, got = verify_hash_entry(entry, s, body, algo)
        tally[verdict] += 1
        kind = 'HASH' if s['os_type'] == OS_SEG_HASH else ('PHDR' if s['os_type'] == OS_SEG_PHDR else '')
        colour = {'PASS': GREEN, 'FAIL': RED}.get(verdict, YELLOW)
        print(f"  {i:<5}{kind:<6}{c(colour, verdict):<8}" + " " * (8 - len(verdict))
              + f"0x{entry.hex()}")
        if verdict == 'PASS' and got is None:
            # not hashed: say why rather than leaving a row of zeros unexplained
            print(f"  {'':<19}{DIM}not hashed - "
                  + ("the hash segment cannot hash itself" if s['os_type'] == OS_SEG_HASH
                     else "segment has no file content") + f"{RESET}")
        elif verdict == 'FAIL':
            print(f"  {'':<19}{c(RED, 'recomputed')} 0x{got.hex()}")
        elif verdict == 'UNEXPECTED':
            print(f"  {'':<19}{DIM}expected an all-zero entry for an unhashed segment{RESET}")
    bad = tally['FAIL'] + tally['UNEXPECTED']
    hashed = sum(1 for s in segs if s['os_type'] != OS_SEG_HASH and s['filesz'])
    if not bad:
        field("Verification", c(GREEN, f"PASS - all {n} entries match"),
              f"{hashed} segments rehashed, {n - hashed} not hashed by design")
    else:
        field("Verification", c(RED, f"FAIL - {bad} of {n} entries do not match"),)

def print_authority_signing(authority, sig, cert_region, show_ou=False):
    certs = parse_certs(cert_region)
    attest, cas, root = classify_chain(certs)

    section(f"{authority} Signature Properties")
    sig_properties(sig, attest['info'] if attest else {})

    section(f"{authority} Certificate Chain Properties")
    field("Total Number of Certificates", len(certs))
    field("Number of Attest Certificates", 1 if attest else 0)
    field("Number of CA Certificates", len(cas))
    field("Number of Root Certificates", 1 if root else 0)

    if attest:
        section(f"{authority} Attest Certificate Properties")
        cert_role_properties(attest)
        if show_ou and attest['info']['ou']:
            section(f"{authority} Attestation Certificate OU Fields")
            for name, val in attest['info']['ou']:
                # a legacy HW_ID OU is 64 bit: upper half is the jtag id / msm_part
                extra = ""
                if name == 'HW_ID' and val:
                    try:
                        n = int(val, 16)
                        extra = hw_id_extra(n >> 32 if len(val) > 8 else n)
                    except ValueError:
                        extra = ""
                field(name, "0x" + val, extra)
    for ca in cas:
        section(f"{authority} CA Certificate Properties")
        cert_role_properties(ca)
    if root:
        section(f"{authority} Root Certificate Properties")
        # root cert hash = the OEM_PK_HASH the device fuses/compares
        field("Root Certificate Hash (SHA256)", "0x" + hashlib.sha256(root['der']).hexdigest())
        field("Root Certificate Hash (SHA384)", "0x" + hashlib.sha384(root['der']).hexdigest())
        cert_role_properties(root)
    return {'authority': authority, 'certs': certs, 'root': root}

# x509 chain details (full subject/issuer/validity + pk hashes)
def print_cert_chains(all_roots, verbose):
    if not any(r['certs'] for r in all_roots):
        return
    section("Certificate Chains (X.509 details)")
    for r in all_roots:
        print(f"\n  {BOLD}{r['authority']} chain{RESET}")
        for cert in _order_chain(r['certs']):
            info = cert['info']
            role = "Root CA" if info['subject'] == info['issuer'] else "Cert"
            print(f"    {BOLD}[{role}]{RESET} @ 0x{cert['offset']:x}")
            print(f"      Subject : {info.get('subject')}")
            print(f"      Issuer  : {info.get('issuer')}")
            print(f"      Validity: {info.get('not_before')} ~ {info.get('not_after')}")
            print(f"      Sig Alg : {info.get('sig_alg')}")
            if info['subject'] == info['issuer'] or verbose >= 1:
                print(f"      {BOLD}Cert-DER SHA256 (OEM_PK_HASH):{RESET} {c(GREEN, hashlib.sha256(cert['der']).hexdigest())}")
                print(f"      {BOLD}Cert-DER SHA384 (OEM_PK_HASH):{RESET} {c(GREEN, hashlib.sha384(cert['der']).hexdigest())}")
                pk256, pk384 = _pubkey_hashes(cert['der'])
                if pk256:
                    print(f"      {DIM}SPKI SHA256 (pubkey only): {pk256}{RESET}")
                if pk384:
                    print(f"      {DIM}SPKI SHA384 (pubkey only): {pk384}{RESET}")
            if verbose >= 2:
                hexdump(cert['der'][:64], base=cert['offset'])

def _order_chain(certs):
    attest, cas, root = classify_chain(certs)
    ordered = ([root] if root else []) + cas + ([attest] if attest and attest is not root else [])
    return ordered + [x for x in certs if x not in ordered]

def _pubkey_hashes(der):
    t1 = t2 = None
    try:
        with tempfile.NamedTemporaryFile(suffix='.der', delete=False) as f:
            f.write(der); t1 = f.name
        pem = subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', t1, '-pubkey', '-noout'],
                             capture_output=True, text=True, timeout=8)
        if pem.returncode != 0:
            return None, None
        with tempfile.NamedTemporaryFile(suffix='.pem', delete=False, mode='w') as f:
            f.write(pem.stdout); t2 = f.name
        dr = subprocess.run(['openssl', 'pkey', '-pubin', '-in', t2, '-outform', 'DER'],
                            capture_output=True, timeout=8)
        if dr.returncode != 0:
            return None, None
        return hashlib.sha256(dr.stdout).hexdigest(), hashlib.sha384(dr.stdout).hexdigest()
    except Exception:
        return None, None
    finally:
        _unlink(t1); _unlink(t2)

# tme segment (apdp / debug policy): nested tlv -> json, same as sectools --inspect
TME_LABEL = {'SvcDebugPolicy': 'OEM DPR', 'SvcRomPatch': 'SLC'}

def tme_tlv(buf):
    # walk tag(u16) len(u16) value(len)
    o = 0
    while o + 4 <= len(buf):
        tag = buf[o] | buf[o + 1] << 8
        ln = buf[o + 2] | buf[o + 3] << 8
        if o + 4 + ln > len(buf):
            break
        yield tag, bytes(buf[o + 4:o + 4 + ln])
        o += 4 + ln

_POS_SIZE = {'data_short': 2, 'data_byte': 1, 'reserve1': 1, 'reserve2': 2, 'reserve3': 3, 'reserve4': 4}

def tme_prim(tag, typ, val):
    # render a leaf value
    if typ in ('byteArray', 'data_byteArray') or typ.startswith('reserve'):
        return "0x" + val.hex()
    iv = int.from_bytes(val, 'little')
    enum = TME_ENUMS.get(tag)
    if enum:
        et, vals = enum
        if et == 'mask':
            return [vals[b] for b in sorted(vals) if b and (iv & b) == b]
        return vals.get(iv, "0x%x" % iv)
    if TME_TAGS.get(tag, ('', ''))[0] == 'CertificateVersion':
        return iv
    return "0x%0*x" % (len(val) * 2, iv)

def tme_body(tag_id, buf):
    # svc commands: leading positional cmd fields (data_*/reserve*) then tlv children
    out = {}
    o = 0
    for cid in TME_RELATIONS.get(tag_id, []):
        cname, ctype = TME_TAGS.get(cid, (f"0x{cid:04x}", ""))
        sz = _POS_SIZE.get(ctype)
        if sz is None:
            break
        out[cname] = tme_prim(cid, ctype, buf[o:o + sz])
        o += sz
    for t, v in tme_tlv(buf[o:]):
        out[TME_TAGS.get(t, (f"0x{t:04x}", ""))[0]] = tme_value(t, v)
    return out

def tme_maparray(buf):
    # repeated element: fields concatenated, new element when a field tag repeats
    elems, cur = [], {}
    for t, v in tme_tlv(buf):
        name = TME_TAGS.get(t, (f"0x{t:04x}", ""))[0]
        if name in cur:
            elems.append(cur); cur = {}
        cur[name] = tme_value(t, v)
    if cur:
        elems.append(cur)
    return elems

def tme_value(tag, val):
    # decode a tag value by its grammar type
    typ = TME_TAGS.get(tag, (f"0x{tag:04x}", "byteArray"))[1]
    if typ == 'map':
        return tme_body(tag, val)
    if typ == 'mapArray':
        return tme_maparray(val)
    if typ == 'intArray':
        return ["0x%08x" % int.from_bytes(val[i:i + 4], 'little') for i in range(0, len(val), 4)]
    return tme_prim(tag, typ, val)

def is_tme_segment(data):
    if len(data) < 4:
        return False
    tag = data[0] | data[1] << 8
    return tag in TME_TAGS and TME_TAGS[tag][0].startswith('Svc')

def print_tme_segment(seg, profiles=None):
    objs = list(tme_tlv(seg))
    section("TME Segment Properties")
    field("Number of TME Objects", len(objs))
    for i, (tag, val) in enumerate(objs, 1):
        name = TME_TAGS.get(tag, (f"0x{tag:04x}", ""))[0]
        field(f"#{i}. {TME_LABEL.get(name, name)} size", 4 + len(val))
    for i, (tag, val) in enumerate(objs, 1):
        name = TME_TAGS.get(tag, (f"0x{tag:04x}", ""))[0]
        section(f"#{i}. {TME_LABEL.get(name, name)} Details")
        obj = {name: tme_value(tag, val)}
        print(json.dumps(_flatten_chipid(obj), indent=4))
        print_tme_augmented(obj, profiles)

# level-2: decode debug vectors to named options using a security profile
# (tag_name, description, profile vector kind, show Value line)
_VEC_BLOCKS = [
    ('DebugVector', 'The Debug Options enabled by the DPR:', 'debug_vector', True),
    ('DebugIPScanDumpPolicyVector', 'The IP Scan Dump Debug Options enabled by the DPR:', 'ip_scan_dump_policy_vector', False),
    ('DebugMemDumpPolicyVector', 'The Memory Dump Debug Options enabled by the DPR:', 'mem_dump_policy_vector', False),
    ('DebugQADDumpPolicyVector', 'The QAD Dump Policy Options enabled by the DPR:', 'qad_dump_policy_vector', False),
    ('DebugRTQADDumpPolicyVector', 'The Runtime QAD Dump Policy Options enabled by the DPR:', 'rt_qad_dump_policy_vector', False),
]
# option id -> description. a missing id means 'Enable <ID> feature.'; a value
# without a trailing '.' means 'Enable <ID> (<value>).'; anything else is used
# as is. the id already carries its own name, so it is not repeated here.
DEBUG_OPTION_DESC = {
    'AOP-ENCRYPTED': 'Enable AOP Data Capture Dump encrypted.',
    'AOP-UNENCRYPTED': 'Enable AOP Data Capture Dump unencrypted.',
    'AOP_DBGEN': 'AOP Invasive Debug',
    'AOP_NIDEN': 'AOP Non-Invasive Debug',
    'APPS-NON-SECURE-ENCRYPTED': 'Enable APPS Non-Secure Data Capture Dump encrypted.',
    'APPS-NON-SECURE-UNENCRYPTED': 'Enable APPS Non-Secure Data Capture Dump unencrypted.',
    'APPS-SECURE-ENCRYPTED': 'Enable APPS Secure Data Capture Dump encrypted.',
    'APPS-SECURE-UNENCRYPTED': 'Enable APPS Secure Data Capture Dump unencrypted.',
    'APPS_DBGEN': 'APPS Non-Secure Invasive Debug',
    'APPS_NIDEN': 'APPS Non-Secure Non-Invasive Debug',
    'CMSR_SW_MODE_REENABLE': 'Enable CMSR_SW_MODE debugging.',
    'CPUCP_DBGEN': 'CPUCP Invasive Debug',
    'CPUCP_NIDEN': 'CPUCP Non-Invasive Debug',
    'DAP_DBGEN': 'DAP Invasive Debug',
    'DAP_NIDEN': 'DAP Non-Invasive Debug',
    'DCC_REENABLE': 'Reenable the DCC feature.',
    'DDRSS-ENCRYPTED': 'Enable DDRSS Scandump encrypted.',
    'DDRSS-UNENCRYPTED': 'Enable DDRSS Scandump unencrypted.',
    'DDRSS_DBGEN': 'DDRSS Invasive Debug',
    'DDRSS_MACH9_FUSE_BIST_REENABLE': 'Reenable the DDRSS_MACH9_FUSE_BIST feature.',
    'DDRSS_MACH9_FUSE_ECC_SYNC_UNCORR_DATA_REENABLE': 'Reenable the DDRSS_MACH9_FUSE_ECC_SYNC_UNCORR_DATA feature.',
    'DDRSS_NIDEN': 'DDRSS Non-Invasive Debug',
    'DEBUG-ENCRYPTED': 'Enable DEBUG Data Capture Dump encrypted.',
    'DEBUG-UNENCRYPTED': 'Enable DEBUG Data Capture Dump unencrypted.',
    'DEBUGBUS_REENABLE': 'Reenable the DEBUGBUS feature.',
    'EUD_REENABLE': 'Reenable the EUD feature.',
    'EVA_DBGEN': 'EVA Invasive Debug',
    'EVA_NIDEN': 'EVA Non-Invasive Debug',
    'GPU-ENCRYPTED': 'Enable GPU Scandump encrypted.',
    'GPU-UNENCRYPTED': 'Enable GPU Scandump unencrypted.',
    'GPU_DBGEN': 'GPU Invasive Debug',
    'GPU_NIDEN': 'GPU Non-Invasive Debug',
    'GPU_PRIVATE_DBGEN': 'GPU_PRIVATE Invasive Debug',
    'GPU_SCANDUMP_REENABLE': 'Reenable the GPU_SCANDUMP feature.',
    'IRIS_DBGEN': 'IRIS/Video Invasive Debug',
    'IRIS_NIDEN': 'IRIS/Video Non-Invasive Debug',
    'LPASS_DBGEN': 'LPASS/ADSP/Audio Invasive Debug',
    'LPASS_NIDEN': 'LPASS/ADSP/Audio Non-Invasive Debug',
    'LPC': 'LPC Debug features',
    'MDSS_DBGEN': 'MDSS/Display Invasive Debug',
    'MDSS_NIDEN': 'MDSS/Display Non-Invasive Debug',
    'MODEM-ENCRYPTED': 'Enable Modem Data Capture Dump encrypted.',
    'MODEM-UNENCRYPTED': 'Enable Modem Data Capture Dump unencrypted.',
    'MSS_SCALAR_DBGEN': 'Modem SCALAR Invasive Debug',
    'MSS_SCALAR_NIDEN': 'Modem SCALAR Non-Invasive Debug',
    'MSS_SCALAR_TRUSTED_DBGEN': 'Modem SCALAR Trusted Invasive Debug',
    'MSS_VECTOR_DBGEN': 'Modem VECTOR Invasive Debug',
    'MSS_VECTOR_NIDEN': 'Modem VECTOR Non-Invasive Debug',
    'MSTR_MEMDUMP_REENABLE': 'Reenable the primary MEMDUMP control.',
    'MSTR_SCANDUMP_REENABLE': 'Reenable the primary SCANDUMP control.',
    'NCC_MICRO_DBGEN': 'NCC Invasive Debug',
    'NCC_MICRO_NIDEN': 'NCC Non-Invasive Debug',
    'PDP_DBGEN': 'PDP Invasive Debug',
    'PDP_NIDEN': 'PDP Non-Invasive Debug',
    'PIMEM_DBGEN': 'PIMEM Invasive Debug',
    'PIMEM_NIDEN': 'PIMEM Non-Invasive Debug',
    'QECP-DEBUG-ENCRYPTED': 'Enable QECP Capture Dump encrypted.',
    'QECP-DEBUG-UNENCRYPTED': 'Enable QECP Data Capture Dump unencrypted.',
    'QECP_DBGEN': 'QECP Invasive Debug',
    'QECP_NIDEN': 'QECP Non-Invasive Debug',
    'QSEE_DBGEN': 'QSEE/TZ/APPS Secure Invasive Debug',
    'QSEE_NIDEN': 'QSEE/TZ/APPS Secure Non-Invasive Debug',
    'SHRM_DBGEN': 'SHRM Invasive Debug',
    'SHRM_NIDEN': 'SHRM Non-Invasive Debug',
    'SMMU-ENCRYPTED': 'Enable SMMU Scandump encrypted.',
    'SMMU-UNENCRYPTED': 'Enable SMMU Scandump unencrypted.',
    'SMMU_SCANDUMP_REENABLE': 'Reenable the SMMU_SCANDUMP feature.',
    'SOCCP_CRASHDBG_DBGEN': 'SOCCP Debug Workload Invasive Debug',
    'SOCCP_DBGEN': 'SOCCP Mission Mode Invasive Debug',
    'SOCCP_NIDEN': 'SOCCP Mission Mode Non-Invasive Debug',
    'SSC_DBGEN': 'SSC/SLPI/Sensors Invasive Debug',
    'SSC_NIDEN': 'SSC/SLPI/Sensors Non-Invasive Debug',
    'TITAN_DBGEN': 'TITAN/Camera Invasive Debug',
    'TITAN_NIDEN': 'TITAN/Camera Non-Invasive Debug',
    'TMERAM_DBGEN': 'TMERAM Invasive Debug',
    'TMERAM_NIDEN': 'TMERAM Non-Invasive Debug',
    'TMEROM_DBGEN': 'TMEROM Invasive Debug',
    'TMEROM_NIDEN': 'TMEROM Non-Invasive Debug',
    'TURING_DBGEN': 'TURING/CDSP/Compute Invasive Debug',
    'TURING_NIDEN': 'TURING/CDSP/Compute Non-Invasive Debug',
    'UBWCP-ENCRYPTED': 'Enable UBWC-P Scandump encrypted.',
    'UBWCP-UNENCRYPTED': 'Enable UBWC-P Scandump unencrypted.',
    'WCSS_DBGEN': 'WCSS Invasive Debug',
    'WCSS_NIDEN': 'WCSS Non-Invasive Debug',
    'WPSS_DBGEN': 'WPSS/WLAN Invasive Debug',
    'WPSS_NIDEN': 'WPSS/WLAN Non-Invasive Debug',
}

# the few chipsets that word an option differently, same encoding
DEBUG_DESC_PER_SOC = {
    '0xa012': {
        ('debug_vector', 'APB2JTAG_REENABLE'): 'Reenable the APB2JTAG feature.',
        ('debug_vector', 'EUD_DISABLE_REENABLE'): 'Reenable the EUD feature.',
        ('debug_vector', 'SMMU_SCAN_DUMP_REENABLE'): 'Reenable the SMMU_SCAN_DUMP feature.',
        ('debug_vector', 'SP_DISABLE_REENABLE'): 'Reenable the SP feature.',
    },
    '0xa01b': {
        ('debug_vector', 'APB2JTAG_REENABLE'): 'Reenable the APB2JTAG feature.',
        ('debug_vector', 'DDRSS_SCANDUMP_REENABLE'): 'Reenable the DDRSS_SCANDUMP feature.',
    },
    '0xa022': {
        ('debug_vector', 'APB2JTAG_REENABLE'): 'Reenable the APB2JTAG feature.',
        ('debug_vector', 'DDRSS_SCANDUMP_REENABLE'): 'Reenable the DDRSS_SCANDUMP feature.',
        ('debug_vector', 'WPSS_DBGEN'): 'WPSS Invasive Debug',
        ('debug_vector', 'WPSS_NIDEN'): 'WPSS Non-Invasive Debug',
    },
    '0xa023': {
        ('debug_vector', 'APB2JTAG_REENABLE'): 'Reenable the APB2JTAG feature.',
        ('mem_dump_policy_vector', 'GPU-ENCRYPTED'): 'Enable GPU Memdump encrypted.',
        ('mem_dump_policy_vector', 'GPU-UNENCRYPTED'): 'Enable GPU Memdump unencrypted.',
    },
    '0xa02a': {
        ('debug_vector', 'APB2JTAG_REENABLE'): 'Reenable the APB2JTAG feature.',
        ('debug_vector', 'WPSS_DBGEN'): 'WPSS Invasive Debug',
        ('debug_vector', 'WPSS_NIDEN'): 'WPSS Non-Invasive Debug',
        ('mem_dump_policy_vector', 'GPU-ENCRYPTED'): 'Enable GPU Memdump encrypted.',
        ('mem_dump_policy_vector', 'GPU-UNENCRYPTED'): 'Enable GPU Memdump unencrypted.',
    },
}

# bit layout per chipset generation, "OPTION@bit ...". two names on one bit
# (LPC@31 LPC_IGNORE@31) is a rename, not a clash - no chipset has both.
DEBUG_LAYOUTS = {
    'dbg_kaanapali':
        'TMEROM_DBGEN@0 TMEROM_NIDEN@1 TMERAM_DBGEN@2 TMERAM_NIDEN@3 AOP_DBGEN@4 AOP_NIDEN@5 ' +
        'SHRM_DBGEN@6 SHRM_NIDEN@7 CPUCP_DBGEN@8 CPUCP_NIDEN@9 QSEE_DBGEN@10 QSEE_NIDEN@11 ' +
        'APPS_DBGEN@12 APPS_NIDEN@13 DAP_DBGEN@14 DAP_NIDEN@15 SOCCP_DBGEN@16 SOCCP_NIDEN@17 ' +
        'SOCCP_CRASHDBG_DBGEN@18 GPU_SCANDUMP_REENABLE@19 APPS_SCANDUMP_REENABLE@20 ' +
        'DDRSS_SCANDUMP_REENABLE@21 MSTR_SCANDUMP_REENABLE@21 SMMU_SCANDUMP_REENABLE@22 ' +
        'MSTR_MEMDUMP_REENABLE@22 APB2JTAG_REENABLE@23 LPC@24 DEBUGBUS_REENABLE@25 DCC_REENABLE@26 ' +
        'EUD_REENABLE@27 GPU_PRIVATE_DBGEN@28 GPU_DBGEN@29 GPU_NIDEN@30 NCC_MICRO_DBGEN@31 ' +
        'NCC_MICRO_NIDEN@32 MSS_VECTOR_DBGEN@33 MSS_VECTOR_NIDEN@34 MSS_SCALAR_DBGEN@35 ' +
        'MSS_SCALAR_NIDEN@36 MSS_SCALAR_TRUSTED_DBGEN@37 TITAN_DBGEN@38 TITAN_NIDEN@39 ' +
        'LPASS_DBGEN@40 LPASS_NIDEN@41 TURING_DBGEN@42 TURING_NIDEN@43 IRIS_DBGEN@44 IRIS_NIDEN@45 ' +
        'MDSS_DBGEN@46 MDSS_NIDEN@47 DDRSS_DBGEN@48 DDRSS_NIDEN@49 PDP_DBGEN@50 PDP_NIDEN@51 ' +
        'EVA_DBGEN@52 EVA_NIDEN@53 WPSS_DBGEN@54 WPSS_NIDEN@55 QECP_DBGEN@56 QECP_NIDEN@57',
    'dbg_pakala':
        'SECURE_BOOT_DISABLE@2 SOCCP_DBGEN@4 SOCCP_NIDEN@5 TIC_REENABLE@6 SOCCP_CRASHDBG_DBGEN@7 ' +
        'NCC_MICRO_DBGEN@8 NCC_MICRO_NIDEN@9 CMSR_SW_MODE_REENABLE@10 TMEROM_DBGEN@11 ' +
        'TMEROM_NIDEN@12 TMERAM_DBGEN@13 TMERAM_NIDEN@14 AOP_DBGEN@15 AOP_NIDEN@16 SHRM_DBGEN@17 ' +
        'CPUCP_DBGEN@19 CPUCP_NIDEN@20 MSS_VECTOR_DBGEN@21 MSS_VECTOR_NIDEN@22 QSEE_DBGEN@23 ' +
        'QSEE_NIDEN@24 DDRSS_MACH9_FUSE_BIST_REENABLE@25 ' +
        'DDRSS_MACH9_FUSE_ECC_SYNC_UNCORR_DATA_REENABLE@26 APB2JTAG_REENABLE@27 GPU_PRIVATE_DBGEN@28 ' +
        'APPS_DBGEN@29 APPS_NIDEN@30 LPC@31 MSS_SCALAR_DBGEN@32 MSS_SCALAR_NIDEN@33 TITAN_DBGEN@36 ' +
        'TITAN_NIDEN@37 LPASS_DBGEN@38 LPASS_NIDEN@39 TURING_DBGEN@40 TURING_NIDEN@41 IRIS_DBGEN@42 ' +
        'IRIS_NIDEN@43 MDSS_DBGEN@44 MDSS_NIDEN@45 DDRSS_DBGEN@46 DDRSS_NIDEN@47 GPU_DBGEN@48 ' +
        'GPU_NIDEN@49 DAP_DBGEN@50 DAP_NIDEN@51 APPS_SCANDUMP_REENABLE@52 DDRSS_SCANDUMP_REENABLE@53 ' +
        'DEBUGBUS_DISABLE_REENABLE@54 DCC_DISABLE_REENABLE@55 EUD_DISABLE_REENABLE@56 ' +
        'SMMU_SCAN_DUMP_REENABLE@57 SP_DISABLE_REENABLE@58 SEC_BOOT_GPIO@59',
    'dbg_waipio':
        'SECURE_BOOT_DISABLE@2 WPSS_DBGEN@4 WPSS_NIDEN@5 TIC_REENABLE@6 DDR_I_MC4@7 DDR_I_MC5@8 ' +
        'WCSS_DBGEN@9 WCSS_NIDEN@10 TMEROM_DBGEN@11 TMEROM_NIDEN@12 TMERAM_DBGEN@13 TMERAM_NIDEN@14 ' +
        'AOP_DBGEN@15 AOP_NIDEN@16 SHRM_DBGEN@17 SHRM_NIDEN@18 CPUCP_DBGEN@19 CPUCP_NIDEN@20 ' +
        'MSS_VECTOR_DBGEN@21 MSS_VECTOR_NIDEN@22 QSEE_DBGEN@23 QSEE_NIDEN@24 PIMEM_DBGEN@25 ' +
        'PIMEM_NIDEN@26 APB2JTAG_REENABLE@27 GPU_PRIVATE_DBGEN@28 APPS_DBGEN@29 APPS_NIDEN@30 LPC@31 ' +
        'LPC_IGNORE@31 MSS_SCALAR_DBGEN@32 MSS_SCALAR_NIDEN@33 SSC_DBGEN@34 SSC_NIDEN@35 ' +
        'TITAN_DBGEN@36 TITAN_NIDEN@37 LPASS_DBGEN@38 LPASS_NIDEN@39 TURING_DBGEN@40 TURING_NIDEN@41 ' +
        'IRIS_DBGEN@42 IRIS_NIDEN@43 MDSS_DBGEN@44 MDSS_NIDEN@45 DDRSS_DBGEN@46 DDRSS_NIDEN@47 ' +
        'GPU_DBGEN@48 GPU_NIDEN@49 DAP_DBGEN@50 DAP_NIDEN@51 APPS_SCANDUMP_REENABLE@52 ' +
        'DDRSS_SCANDUMP_REENABLE@53 DEBUGBUS_DISABLE_REENABLE@54 DCC_DISABLE_REENABLE@55 ' +
        'EUD_DISABLE_REENABLE@56 SMMU_SCAN_DUMP_REENABLE@57 SP_DISABLE_REENABLE@58 SEC_BOOT_GPIO@59 ' +
        'DISABLE_SEC_BOOT_GPIO@59',
    'ipscan_hawi':
        'GPU-UNENCRYPTED@0 GPU-ENCRYPTED@1 DDRSS-UNENCRYPTED@2 DDRSS-ENCRYPTED@3 SMMU-UNENCRYPTED@4 ' +
        'SMMU-ENCRYPTED@5',
    'ipscan_pakala':
        'SMMU-UNENCRYPTED@0 SMMU-ENCRYPTED@1 GPU-UNENCRYPTED@2 GPU-ENCRYPTED@3 UBWCP-UNENCRYPTED@4 ' +
        'UBWCP-ENCRYPTED@5 DDRSS-UNENCRYPTED@6 DDRSS-ENCRYPTED@7',
    'memdump':
        'GPU-UNENCRYPTED@0 GPU-ENCRYPTED@1',
    'qad':
        'APPS-NON-SECURE-UNENCRYPTED@0 APPS-NON-SECURE-ENCRYPTED@1 APPS-SECURE-UNENCRYPTED@2 ' +
        'APPS-SECURE-ENCRYPTED@3 DEBUG-UNENCRYPTED@8 DEBUG-ENCRYPTED@9 AOP-UNENCRYPTED@10 ' +
        'AOP-ENCRYPTED@11 MODEM-UNENCRYPTED@12 MODEM-ENCRYPTED@13 QECP-DEBUG-UNENCRYPTED@24 ' +
        'QECP-DEBUG-ENCRYPTED@25',
    'rtqad':
        'APPS-NON-SECURE-UNENCRYPTED@0 APPS-NON-SECURE-ENCRYPTED@1 APPS-SECURE-UNENCRYPTED@2 ' +
        'APPS-SECURE-ENCRYPTED@3 DEBUG-UNENCRYPTED@8 DEBUG-ENCRYPTED@9 AOP-UNENCRYPTED@10 ' +
        'AOP-ENCRYPTED@11 MODEM-UNENCRYPTED@12 MODEM-ENCRYPTED@13 QECP-DEBUG-UNENCRYPTED@24 ' +
        'QECP-DEBUG-ENCRYPTED@25',
}

# soc -> kind -> (layout, edits). edit: '-OPTION' absent, 'OPTION@bit' moved/added.
DEBUG_VECTORS = {
    '0xa001': {  # WAIPIO / SM8450
        'debug_vector': ('dbg_waipio',
            '-DDR_I_MC4 -DDR_I_MC5 -DISABLE_SEC_BOOT_GPIO -LPC -LPC_IGNORE -SEC_BOOT_GPIO ' +
            '-WCSS_DBGEN -WCSS_NIDEN -WPSS_DBGEN -WPSS_NIDEN'),
    },
    '0xa003': {  # KAILUA / SM8550
        'debug_vector': ('dbg_waipio',
            '-DDR_I_MC4 -DDR_I_MC5 -DISABLE_SEC_BOOT_GPIO -LPC -LPC_IGNORE -PIMEM_DBGEN -PIMEM_NIDEN ' +
            '-SEC_BOOT_GPIO -SSC_DBGEN -SSC_NIDEN -WCSS_DBGEN -WCSS_NIDEN -WPSS_DBGEN -WPSS_NIDEN'),
    },
    '0xa004': {  # FILLMORE / SM7450
        'debug_vector': ('dbg_waipio',
            '-DISABLE_SEC_BOOT_GPIO -LPC -LPC_IGNORE -SEC_BOOT_GPIO -SSC_DBGEN -SSC_NIDEN ' +
            '-WCSS_DBGEN -WCSS_NIDEN'),
    },
    '0xa005': {  # NETRANI / SM6450
        'debug_vector': ('dbg_waipio',
            '-DISABLE_SEC_BOOT_GPIO -IRIS_NIDEN -LPC -LPC_IGNORE -MDSS_DBGEN -MDSS_NIDEN ' +
            '-SEC_BOOT_GPIO -SSC_DBGEN -SSC_NIDEN'),
    },
    '0xa00c': {  # LANAI / SM8650
        'debug_vector': ('dbg_waipio',
            '-DDR_I_MC4 -DDR_I_MC5 -DISABLE_SEC_BOOT_GPIO -LPC_IGNORE -PIMEM_DBGEN -PIMEM_NIDEN ' +
            '-SHRM_NIDEN -SSC_DBGEN -SSC_NIDEN -WCSS_DBGEN -WCSS_NIDEN -WPSS_DBGEN -WPSS_NIDEN'),
    },
    '0xa010': {  # CLARENCE / SM4450
        'debug_vector': ('dbg_waipio',
            '-IRIS_NIDEN -LPC -MDSS_DBGEN -MDSS_NIDEN -SEC_BOOT_GPIO -SHRM_NIDEN -SSC_DBGEN ' +
            '-SSC_NIDEN -TURING_DBGEN -TURING_NIDEN'),
    },
    '0xa012': {  # PAKALA / SM8750
        'debug_vector': ('dbg_pakala', ''),
        'ip_scan_dump_policy_vector': ('ipscan_pakala', '-DDRSS-ENCRYPTED -DDRSS-UNENCRYPTED'),
        'qad_dump_policy_vector': ('qad', '-QECP-DEBUG-ENCRYPTED -QECP-DEBUG-UNENCRYPTED'),
    },
    '0xa013': {  # PALAWAN / SM8635, SM7675
        'debug_vector': ('dbg_waipio',
            '-DDR_I_MC4 -DDR_I_MC5 -DISABLE_SEC_BOOT_GPIO -LPC_IGNORE -PIMEM_DBGEN -PIMEM_NIDEN ' +
            '-SHRM_NIDEN -SSC_DBGEN -SSC_NIDEN -WCSS_DBGEN -WCSS_NIDEN'),
    },
    '0xa01b': {  # KAANAPALI / SM8850
        'debug_vector': ('dbg_kaanapali',
            '-MSTR_MEMDUMP_REENABLE -MSTR_SCANDUMP_REENABLE -QECP_DBGEN -QECP_NIDEN -SHRM_NIDEN ' +
            '-WPSS_DBGEN -WPSS_NIDEN'),
        'ip_scan_dump_policy_vector': ('ipscan_pakala', '-UBWCP-ENCRYPTED -UBWCP-UNENCRYPTED'),
        'qad_dump_policy_vector': ('qad', '-QECP-DEBUG-ENCRYPTED -QECP-DEBUG-UNENCRYPTED'),
    },
    '0xa022': {  # MOLOKAI / SM8845
        'debug_vector': ('dbg_kaanapali', '-MSTR_MEMDUMP_REENABLE -MSTR_SCANDUMP_REENABLE -QECP_DBGEN -QECP_NIDEN -SHRM_NIDEN'),
        'ip_scan_dump_policy_vector': ('ipscan_pakala', '-UBWCP-ENCRYPTED -UBWCP-UNENCRYPTED'),
        'qad_dump_policy_vector': ('qad', '-QECP-DEBUG-ENCRYPTED -QECP-DEBUG-UNENCRYPTED'),
    },
    '0xa023': {  # HAWI / SM8975
        'debug_vector': ('dbg_kaanapali',
            '-DDRSS_SCANDUMP_REENABLE -GPU_SCANDUMP_REENABLE -SMMU_SCANDUMP_REENABLE ' +
            '-SOCCP_CRASHDBG_DBGEN -WPSS_DBGEN -WPSS_NIDEN'),
        'ip_scan_dump_policy_vector': ('ipscan_hawi', ''),
        'mem_dump_policy_vector': ('memdump', ''),
        'qad_dump_policy_vector': ('qad', ''),
        'rt_qad_dump_policy_vector': ('rtqad', ''),
    },
    '0xa02a': {  # MAILI / SM8950
        'debug_vector': ('dbg_kaanapali',
            '-DDRSS_SCANDUMP_REENABLE -GPU_SCANDUMP_REENABLE -SMMU_SCANDUMP_REENABLE ' +
            '-SOCCP_CRASHDBG_DBGEN'),
        'ip_scan_dump_policy_vector': ('ipscan_hawi', ''),
        'mem_dump_policy_vector': ('memdump', ''),
        'qad_dump_policy_vector': ('qad', ''),
        'rt_qad_dump_policy_vector': ('rtqad', ''),
    },
}

def _option_desc(kind, oid, per_soc):
    """rebuild a description from what the option id already says"""
    text = per_soc.get((kind, oid), DEBUG_OPTION_DESC.get(oid))
    if text is None:
        return f'Enable {oid} feature.'
    return text if text.endswith('.') else f'Enable {oid} ({text}).'

def _expand_debug_vectors():
    """DEBUG_LAYOUTS + DEBUG_VECTORS -> {soc: {kind: [(bit, id, description)]}}."""
    out = {}
    for soc, kinds in DEBUG_VECTORS.items():
        per = DEBUG_DESC_PER_SOC.get(soc, {})
        for kind, (layout, edits) in kinds.items():
            bits = {}
            for item in DEBUG_LAYOUTS[layout].split():
                oid, _, bit = item.partition('@')
                bits[oid] = bit
            for edit in edits.split():
                if edit.startswith('-'):
                    bits.pop(edit[1:], None)
                else:
                    oid, _, bit = edit.partition('@')
                    bits[oid] = bit
            # profiles list options by ascending bit, so sorting restores the order
            out.setdefault(soc, {})[kind] = [
                (bit, oid, _option_desc(kind, oid, per))
                for oid, bit in sorted(bits.items(), key=lambda kv: int(kv[1]))]
    return out

DEFAULT_DEBUG_OPTIONS = _expand_debug_vectors()

def load_security_profiles(paths):
    # soc hw version (lower) -> {vector kind: [(bit spec, id, description)]}
    kinds = {'debug_vector': 'debug_vector_option', 'ip_scan_dump_policy_vector': 'scan_dump_ip',
             'mem_dump_policy_vector': 'mem_dump_type', 'qad_dump_policy_vector': 'qad',
             'rt_qad_dump_policy_vector': 'qad'}
    lname = lambda e: e.tag.split('}')[-1]
    prof = {soc: dict(d) for soc, d in SOC_PROFILES.items()}
    for p in paths or []:
        try:
            root = ET.parse(p).getroot()
        except Exception as e:
            # a mistyped path used to be ignored in silence, leaving the user to
            # think the profile had been applied
            print(c(RED, f"  --security-profile {p}: cannot read ({e})"))
            continue
        socs = []
        for e in root.iter():
            if lname(e) == 'soc_hw_versions':
                socs = [(v.text or '').strip().lower() for v in e if lname(v) == 'value' and v.text]
                break
        data = {}
        for kind, item in kinds.items():
            opts = []
            for cont in root.iter():
                if lname(cont) != kind:
                    continue
                for o in cont.iter():
                    if lname(o) != item:
                        continue
                    bit = desc = None
                    for ch in o:
                        if lname(ch) in ('bit', 'bits'):
                            bit = (ch.text or '').strip()
                        elif lname(ch) == 'description':
                            desc = (ch.text or '').strip()
                    if bit is not None:
                        opts.append((bit, o.get('id'), desc or ''))
            if opts:
                data[kind] = opts
        fuse_rows = []
        for fr in root.iter():
            if lname(fr) != 'fuse_region':
                continue
            rid = fr.get('id')
            for row in fr:
                if lname(row) != 'fuse_row':
                    continue
                try:
                    addr = int(row.get('address'), 16)
                except (TypeError, ValueError):
                    continue
                fuses = []
                for fu in row:
                    if lname(fu) != 'fuse':
                        continue
                    nm = bt = rc = None
                    for ch in fu:
                        t = lname(ch)
                        if t == 'name': nm = (ch.text or '').strip()
                        elif t == 'bits': bt = (ch.text or '').strip()
                        elif t == 'recommendation': rc = (ch.text or '').strip()
                    if nm and bt is not None:
                        fuses.append((nm, bt, rc))
                if fuses:
                    fuse_rows.append((addr, rid, fuses))
        if fuse_rows:
            data['fuse_table'] = fuse_rows
        sw_ids = {}
        for img in root.iter():
            if lname(img) != 'image' or not img.get('id'):
                continue
            for ch in img:
                if lname(ch) != 'sw_id' or not (ch.text or '').strip():
                    continue
                try:
                    sid = int(ch.text.strip(), 16)
                except ValueError:
                    continue
                prev = sw_ids.get(sid)
                # several images can share an id; keep them all, in document order
                sw_ids[sid] = img.get('id') if not prev else f"{prev} / {img.get('id')}"
        if sw_ids:
            data['sw_ids'] = sw_ids
        if not socs:
            print(c(YELLOW, f"  --security-profile {p}: no <soc_hw_versions>, ignored"))
        for soc in socs:
            base = prof.setdefault(soc, {})
            for k, v in data.items():
                if k == 'sw_ids':
                    # per-id merge: the xml wins where it speaks, built-ins fill
                    # the rest, so a partial image_list keeps the other names
                    base['sw_ids'] = {**(base.get('sw_ids') or {}), **v}
                else:
                    # a vector/fuse table is one soc's complete bit layout -
                    # mixing two sources there would mis-decode bits, so replace
                    base[k] = v
            # which keys this xml supplied, so output can name its own source
            base['xml_keys'] = set(base.get('xml_keys', ())) | set(data)
            base.setdefault('name', root.get('id'))
    return prof

def _tme_find(d, name):
    # first value for key `name` anywhere in the object tree
    if isinstance(d, dict):
        for k, v in d.items():
            if k == name:
                return v
            r = _tme_find(v, name)
            if r is not None:
                return r
    elif isinstance(d, list):
        for x in d:
            r = _tme_find(x, name)
            if r is not None:
                return r
    return None

def _vec_rows(hexval, options):
    # little-endian value; one row per set bit
    h = hexval[2:] if hexval.startswith('0x') else hexval
    try:
        # every vector tag is a byteArray so h is even, but an enum fallback can
        # render an odd number of nibbles - pad rather than raise on it
        v = int.from_bytes(bytes.fromhex(h.zfill(len(h) + len(h) % 2)), 'little')
    except ValueError:
        return None
    bmap = {}
    for spec, oid, desc in options:
        rng = range(int(spec.split('-')[0]), int(spec.split('-')[1]) + 1) if '-' in spec else [int(spec)]
        for b in rng:
            bmap[b] = (oid, desc)
    rows = [('Bit', 'ID', 'Description')]
    for b in range(v.bit_length()):
        if v >> b & 1:
            oid, desc = bmap.get(b, ('UNKNOWN', 'Not specified in the provided Security Profile.'))
            rows.append((str(b), oid, desc))
    return rows if len(rows) > 1 else None

def _render_table(rows):
    cols = range(len(rows[0]))
    w = [max(len(str(r[i])) for r in rows) for i in cols]
    line = lambda r: "|" + "|".join(" " + str(r[i]).ljust(w[i] + 1) + " " for i in cols) + "|"
    sep = "|" + "|".join("-" * (w[i] + 3) for i in cols) + "|"
    return "\n".join([line(rows[0]), sep] + [line(r) for r in rows[1:]])

def print_tme_augmented(obj, profiles):
    # decode debug vectors to named options; use a provided profile if it matches
    # this soc, else the built-in table so it works without --security-profile
    soc = _tme_find(obj, 'SocHardwareVersion')
    if not isinstance(soc, str):
        return
    key = soc[:-4].lower()
    data = (profiles or SOC_PROFILES).get(key)
    if not data:
        return
    builtin = not set(data.get('xml_keys', ())) & {k for _, _, k, _ in _VEC_BLOCKS}
    out = []
    for tag, desc, kind, show_val in _VEC_BLOCKS:
        opts = data.get(kind)
        val = _tme_find(obj, tag)
        if not opts or not isinstance(val, str):
            continue
        rows = _vec_rows(val, opts)
        if not rows:
            continue
        block = "\n" + desc + (f"\nValue: {val}" if show_val else "") + "\n" + _render_table(rows)
        out.append(block)
    if not out:
        return
    if builtin:
        print(f"\n{DIM}(debug options from built-in table; pass --security-profile <xml> for the exact per-soc set){RESET}")
    for block in out:
        print(block)


def _flatten_chipid(o):
    # list ChipUniqueIdentifier fields flat instead of as a nested struct
    if isinstance(o, dict):
        new = {}
        for k, v in o.items():
            if k == 'ChipUniqueIdentifier' and isinstance(v, dict):
                for kk, vv in v.items():
                    new[f'ChipUniqueIdentifier {kk}'] = _flatten_chipid(vv)
            else:
                new[k] = _flatten_chipid(v)
        return new
    if isinstance(o, list):
        return [_flatten_chipid(x) for x in o]
    return o

# multi-image segment (MULT): a signed elf whose load segment holds an image list
MULTI_IMAGE_MAGIC = b'MULT'
MI_NUM_RESERVED = 32
MI_HASH_ALGO = {2: 'SHA256', 3: 'SHA384'}
MI_HASH_LEN = {2: 32, 3: 48}

def is_multi_image_segment(seg):
    return len(seg) >= 4 and seg[:4] == MULTI_IMAGE_MAGIC

def print_multi_image_segment(seg):
    fmt = '<4sI' + 'Q' * MI_NUM_RESERVED + 'II'
    hdr_size = struct.calcsize(fmt)
    section("Multi-Image Segment Header")
    if len(seg) < hdr_size:
        print(c(RED, f"  Truncated: a multi-image header is {hdr_size} bytes,"
                     f" the segment has {len(seg)}."))
        return
    vals = struct.unpack_from(fmt, seg, 0)
    version, num_entries, algo = vals[1], vals[-2], vals[-1]
    field("Magic", vals[0].decode('latin1'))
    field("Version", version)
    field("Number of Image Entries", num_entries)
    field("Hash Algorithm", MI_HASH_ALGO.get(algo, algo))
    if num_entries:
        hlen = MI_HASH_LEN.get(algo, 48)
        efmt = f'<II{hlen}s'
        esz = struct.calcsize(efmt)
        fits = max(0, len(seg) - hdr_size) // esz
        if num_entries > fits:
            print(c(RED, f"  Truncated: header declares {num_entries} entries,"
                         f" only {fits} fit in the segment."))
            num_entries = fits
        rows = [('Index', 'Software ID', 'Secondary Software ID', 'Hash')]
        off = hdr_size
        for i in range(num_entries):
            sw, ssw, h = struct.unpack_from(efmt, seg, off)
            rows.append((str(i), hexs(sw), hexs(ssw), h.hex()))
            off += esz
        if len(rows) > 1:
            section("Multi-Image Segment Entries")
            print(_render_table(rows))

# sec_dat / SEC-ELF fuse image (magic ca51723b 296f122a). region/operation names
# and struct layouts are taken from sectools common/parser/sec_dat.
SECDAT_MAGIC1, SECDAT_MAGIC2 = 0x3B7251CA, 0x2A126F29
SECDAT_SEG_TYPE = {0: 'Efuse', 1: 'Key Provision'}
SECDAT_REGION_V1 = {0: 'OEM_SEC_BOOT', 1: 'OEM_PK_HASH', 2: 'SEC_HW_KEY', 3: 'OEM_CONFIG',
    4: 'READ_WRITE_PERM', 5: 'SPARE_REG19', 6: 'GENERAL', 7: 'FEC_EN', 8: 'ANTI_ROLLBACK_2',
    9: 'ANTI_ROLLBACK_3', 10: 'PK_HASH1', 11: 'IMAGE_ENCR_KEY1', 12: 'OEM_SECURE', 13: 'MRC_2_0',
    14: 'OEM_SPARE', 15: 'OEM_PRODUCT_SEED', 16: 'ANTI_ROLLBACK_1', 17: 'TME_RW_PERM',
    18: 'TME_FEC_EN', 19: 'TME_OEM', 20: 'RFA_CALIBRATION_OEM', 21: 'RFA_SW_OEM', 22: 'QC_SPARE'}
SECDAT_OP_V1 = {0: 'BLOW', 1: 'VERIFY_MASK', 2: 'BLOW_RANDOM'}
SECDAT_REGION_V3 = {0: 'OEM_SEC_BOOT', 1: 'OEM_PK_HASH', 2: 'SEC_HW_KEY', 3: 'OEM_CONFIG',
    4: 'READ_PERM', 5: 'WRITE_PERM', 6: 'FEC_EN', 7: 'ANTI_ROLLBACK', 8: 'IMAGE_ENCR_KEY',
    9: 'MRC_2_0', 10: 'OEM_SPARE', 11: 'OEM_PRODUCT_SEED', 12: 'TME_RW_PERM', 13: 'TME_FEC_EN',
    14: 'TME_OEM', 15: 'TME_SPARE', 16: 'OEM_SECURE'}
SECDAT_OP_V3 = {0: 'BLOW', 1: 'BLOW_RANDOM'}
# region -> its bitfield names, once, in a fixed order. ';' separated: a few
# msm8996 names contain spaces. only regions where this beats writing the
# names on every row are listed; the rest stay inline in FUSE_ROWS.
FUSE_FIELDS = {
    'DEBUG_DISABLE':
        'SHRM_DBGEN_DISABLE;SHRM_NIDEN_DISABLE;CPUCP_DBGEN_DISABLE;CPUCP_NIDEN_DISABLE;' +
        'QSEE_DBGEN_DISABLE;QSEE_NIDEN_DISABLE;PIMEM_DBGEN_DISABLE;PIMEM_NIDEN_DISABLE;' +
        'APPS_DBGEN_DISABLE;APPS_NIDEN_DISABLE;MSS_SCALAR_DBGEN_DISABLE;MSS_SCALAR_NIDEN_DISABLE;' +
        'SSC_DBGEN_DISABLE;SSC_NIDEN_DISABLE;TITAN_DBGEN_DISABLE;TITAN_NIDEN_DISABLE;' +
        'LPASS_DBGEN_DISABLE;LPASS_NIDEN_DISABLE;TURING_DBGEN_DISABLE;TURING_NIDEN_DISABLE;' +
        'IRIS_DBGEN_DISABLE;IRIS_NIDEN_DISABLE;MDSS_DBGEN_DISABLE;MDSS_NIDEN_DISABLE;' +
        'DDRSS_DBGEN_DISABLE;DDRSS_NIDEN_DISABLE;GPU_DBGEN_DISABLE;GPU_NIDEN_DISABLE;' +
        'DAP_DBGEN_DISABLE;DAP_NIDEN_DISABLE;APPS_SCANDUMP_DISABLE;DDRSS_SCANDUMP_DISABLE;' +
        'DEBUGBUS_DISABLE;DCC_DISABLE;SMMU_SCANDUMP_DISABLE;WPSS_DBGEN_DISABLE;WPSS_NIDEN_DISABLE;' +
        'WCSS_DBGEN_DISABLE;WCSS_NIDEN_DISABLE;LPC_IGNORE_DISABLE;SOCCP_DBGEN_DISABLE;' +
        'SOCCP_NIDEN_DISABLE;AOP_NIDEN_DISABLE;PDP_NIDEN_DISABLE;EVA_DBGEN_DISABLE;EVA_NIDEN_DISABLE;' +
        'MSTR_SCANDUMP_DISABLE;MSTR_MEMDUMP_DISABLE;MSS_SCALAR_TRUSTED_DBGEN_DISABLE',
    'FUSE_REDUNDANCY_ENABLE': 'MRC_HASH_FEC_ENABLE;OEM_PRODUCT_SEED_FEC_ENABLE',
    'MRC':
        'OEM_ROOT_CERT_ACTIVATION_LIST_0;OEM_ROOT_CERT_ACTIVATION_LIST_1;' +
        'OEM_ROOT_CERT_ACTIVATION_LIST_2;OEM_ROOT_CERT_ACTIVATION_LIST_3;' +
        'OEM_ROOT_CERT_REVOCATION_LIST_0;OEM_ROOT_CERT_REVOCATION_LIST_1;' +
        'OEM_ROOT_CERT_REVOCATION_LIST_2;OEM_ROOT_CERT_REVOCATION_LIST_3',
    'OEM_CONFIG':
        'E_DLOAD_DISABLE;ENUM_TIMEOUT;FORCE_DLOAD_DISABLE;FORCE_USB_BOOT_GPIO_DISABLE;' +
        'SDCC_ADMA_DISABLE;FAST_BOOT;PBL_QSPI_BOOT_EDL_ENABLED;SPI_CLK_BOOT_FREQ;' +
        'PBL_FDL_TIMEOUT_RESET_FEATURE_ENABLE;WDOG_EN;PBL_LOG_DISABLE;PBL_USB_TYPE_C_DISABLE;' +
        'ROOT_CERT_TOTAL_NUM;QSPI_DMA_DISABLE;USB_SS_DISABLE;USB_PIPO_DISABLE;SP_DISABLE;' +
        'DEBUG_POLICY_DISABLE;PBL_FDL_TIMEOUT_RESET_TO_VAL;SPU_ENABLEMENT_OPTION;SP_FIPS_ENABLE;' +
        'TZ_SW_CRYPTO_FIPS_ENABLE;SP_FIPS_OVERRIDE;SPU_IAR_ENABLED;SPARE_REG0_SECURE;' +
        'SPARE_REG1_SECURE;SP_ARI_TEST_MODE_FEATURE_ENABLE;SP_ARI_SUSPENSION_FEATURE_ENABLE;' +
        'EKU_ENFORCEMENT_EN;DISABLE_RSA;OEM_HW_ID;OEM_PRODUCT_ID;PERIPH_PID;PERIPH_VID;' +
        'ANTI_ROLLBACK_FEATURE_EN;SPARE_REG2_SECURE;SPARE_REG3_SECURE;PERIPH_CTRL;' +
        'NO_OPTIONAL_LOADING_IN_PBL;KEY_DEV_ENABLE;DEBUG_UART_BAUDRATE',
    'OEM_PRODUCT_SEED': 'OEM_PRODUCT_SEED;FEC_128;FEC_129;FEC_130;FEC_214;FEC_215;FEC_216',
    'OEM_SECURITY_POLICY':
        'DISALLOW_SOC_DEBUG;ENFORCE_OEM_AUTHZ_ON_SOC_DEBUG;ENFORCE_OEM_AUTHZ_ON_FUSE_OVERRIDES;' +
        'ENFORCE_OEM_AUTHZ_ON_ROM_PATCH;ACTIVATE_SECURITY_POLICY;OEM_DEVICE_LCS;AUTH_EN;' +
        'PK_HASH_IN_FUSE;USE_SERIAL_NUM;ROM_PK_HASH_IDX;DISALLOW_TME_DEBUG;DISALLOWSOC_DEBUG;' +
        'OEM_ALL_DEBUG_DISABLE_FUSE',
    'OEM_SPARE_0': 'OEM_SPARE_0',
    'OEM_SPARE_1': 'OEM_SPARE_1',
    'OEM_SPARE_2': 'OEM_SPARE_2',
    'OEM_SPARE_3': 'OEM_SPARE_3',
    'READ_PERMISSIONS': 'OEM_PRODUCT_SEED_READ_DISABLE;OEM_SPARE_0_READ_DISABLE;OEM_SPARE_1_READ_DISABLE',
    'WRITE_PERMISSIONS':
        'OEM_SECURITY_POLICY_WRITE_DISABLE;WRITE_PERMISSIONS_WRITE_DISABLE;' +
        'READ_PERMISSIONS_WRITE_DISABLE;FUSE_REDUNDANCY_ENABLE_WRITE_DISABLE;' +
        'DEBUG_DISABLE_WRITE_DISABLE;OEM_CONFIG_WRITE_DISABLE;ANTI_ROLLBACK_WRITE_DISABLE;' +
        'MRC_HASH_WRITE_DISABLE;OEM_PRODUCT_SEED_WRITE_DISABLE;OEM_SPARE_0_WRITE_DISABLE;' +
        'OEM_SPARE_1_WRITE_DISABLE;OEM_SPARE_2_WRITE_DISABLE;OEM_SPARE_3_WRITE_DISABLE',
}

# soc -> [(row address, region, bits)]. bits lines up with FUSE_FIELDS[region];
# '-' absent, '17:16' range, '1=0x3' recommended value, a leading '+N' skips
# the first N names. a region not in FUSE_FIELDS keeps 'NAME@bits=rec;...'.
FUSE_ROWS = {
    '0xa001': [  # WAIPIO / SM8450
        (0x221c01b0, 'OEM_SECURITY_POLICY', '0 1 4 5 11 17:16 33 34 35 39:36'),
        (0x221c01a0, 'MRC', '17 18 19 20 21 22 23 24'),
        (0x221c0200, 'WRITE_PERMISSIONS', '6 8 9 10 11 13 17 25 26 31 32'),
        (0x221c0208, 'READ_PERMISSIONS', '26'),
        (0x221c0210, 'FUSE_REDUNDANCY_ENABLE', '25 26'),
        (0x221c0218, 'DEBUG_DISABLE',
         '6 7 8 9 12 13 14 15 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 ' +
         '54 55 56 57 59'),
        (0x221c0230, 'OEM_CONFIG', '0 1 2 3 4 9:5 10 11 13 14 15 16 18:17 19 22 23 27 28 30:29'),
        (0x221c0238, 'OEM_CONFIG', '+19 2:1 3 4 6 10 12 13 16 17 30 31 47:32 63:48'),
        (0x221c0240, 'OEM_CONFIG', '+32 15:0 31:16 35:32'),
        (0x221c0500, 'MRC_HASH', 'MRC_HASH@55:0;FEC_124@62:56'),
        (0x221c0508, 'MRC_HASH', 'MRC_HASH@55:0;FEC_125@62:56'),
        (0x221c0510, 'MRC_HASH', 'MRC_HASH@55:0;FEC_126@62:56'),
        (0x221c0518, 'MRC_HASH', 'MRC_HASH@55:0;FEC_127@62:56'),
        (0x221c0520, 'MRC_HASH', 'MRC_HASH@55:0;FEC_128@62:56'),
        (0x221c0528, 'MRC_HASH', 'MRC_HASH@55:0;FEC_129@62:56'),
        (0x221c0530, 'MRC_HASH', 'MRC_HASH@55:0;FEC_130@62:56'),
        (0x221c0538, 'MRC_HASH', 'MRC_HASH@55:0;FEC_131@62:56'),
        (0x221c0540, 'MRC_HASH', 'MRC_HASH@55:0;FEC_132@62:56'),
        (0x221c0548, 'MRC_HASH', 'MRC_HASH@7:0;FEC_133@62:56'),
        (0x221c0550, 'OEM_PRODUCT_SEED', '55:0 62:56'),
        (0x221c0558, 'OEM_PRODUCT_SEED', '55:0 - 62:56'),
        (0x221c0560, 'OEM_PRODUCT_SEED', '15:0 - - 62:56'),
        (0x221c0fe0, 'OEM_SPARE_0', '63:0'),
        (0x221c0fe8, 'OEM_SPARE_0', '63:0'),
        (0x221c0ff0, 'OEM_SPARE_1', '63:0'),
        (0x221c0ff8, 'OEM_SPARE_1', '63:0'),
    ],
    '0xa003': [  # KAILUA / SM8550
        (0x221c0080, 'MRC', '17 18 19 20 21 22 23 24'),
        (0x221c0090, 'OEM_SECURITY_POLICY', '0 1 4 5 11 17:16 33 34 35 39:36'),
        (0x221c00e0, 'WRITE_PERMISSIONS', '5 7 8 9 10 12 16 24 25 31 32'),
        (0x221c00e8, 'READ_PERMISSIONS', '25'),
        (0x221c00f0, 'FUSE_REDUNDANCY_ENABLE', '24 25'),
        (0x221c00f8, 'DEBUG_DISABLE',
         '6 7 8 9 12 13 - - 32 33 34 35 - - 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 ' +
         '55 56 57 59'),
        (0x221c0110, 'OEM_CONFIG', '0 1 2 3 4 9:5 10 11 13 14 15 16 18:17 19 22 23 27 28 30:29'),
        (0x221c0118, 'OEM_CONFIG', '+19 2:1 3 4 6 10 12 13 16 17 30 31 47:32 63:48'),
        (0x221c0120, 'OEM_CONFIG', '+32 15:0 31:16 35:32'),
        (0x221c0250, 'ANTI_ROLLBACK', 'PERIPH_CTRL@2'),
        (0x221c0420, 'MRC_HASH', 'MRC_HASH@55:0;FEC_124@62:56'),
        (0x221c0428, 'MRC_HASH', 'MRC_HASH@55:0;FEC_125@62:56'),
        (0x221c0430, 'MRC_HASH', 'MRC_HASH@55:0;FEC_126@62:56'),
        (0x221c0438, 'MRC_HASH', 'MRC_HASH@55:0;FEC_127@62:56'),
        (0x221c0440, 'MRC_HASH', 'MRC_HASH@55:0;FEC_128@62:56'),
        (0x221c0448, 'MRC_HASH', 'MRC_HASH@55:0;FEC_129@62:56'),
        (0x221c0450, 'MRC_HASH', 'MRC_HASH@55:0;FEC_130@62:56'),
        (0x221c0458, 'MRC_HASH', 'MRC_HASH@55:0;FEC_131@62:56'),
        (0x221c0460, 'MRC_HASH', 'MRC_HASH@55:0;FEC_132@62:56'),
        (0x221c0468, 'MRC_HASH', 'MRC_HASH@7:0;FEC_133@62:56'),
        (0x221c0470, 'OEM_PRODUCT_SEED', '55:0 62:56'),
        (0x221c0478, 'OEM_PRODUCT_SEED', '55:0 - 62:56'),
        (0x221c0480, 'OEM_PRODUCT_SEED', '15:0 - - 62:56'),
        (0x221c0fa0, 'OEM_SPARE_0', '63:0'),
        (0x221c0fa8, 'OEM_SPARE_0', '63:0'),
        (0x221c0fb0, 'OEM_SPARE_1', '63:0'),
        (0x221c0fb8, 'OEM_SPARE_1', '63:0'),
    ],
    '0xa004': [  # FILLMORE / SM7450
        (0x221c01a0, 'MRC', '17 18 19 20 21 22 23 24'),
        (0x221c01b0, 'OEM_SECURITY_POLICY', '0 1 4 5 11 17:16 33 34 35 39:36'),
        (0x221c0200, 'WRITE_PERMISSIONS', '6 8 9 10 11 13 17 25 26 31 32 33 34'),
        (0x221c0210, 'FUSE_REDUNDANCY_ENABLE', '25 26'),
        (0x221c0208, 'READ_PERMISSIONS', '26'),
        (0x221c0218, 'DEBUG_DISABLE',
         '6 7 8 9 12 13 14 15 32 33 34 35 - - 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 ' +
         '54 55 56 57 59 21 22'),
        (0x221c0230, 'OEM_CONFIG', '0 1 2 3 4 9:5 10 11 13 14 15 16 18:17 19 22 23 - 28 30:29'),
        (0x221c0238, 'OEM_CONFIG', '+21 4 - - 12 13 - - 30 31 47:32 63:48 - - - 14 15'),
        (0x221c0240, 'OEM_CONFIG', '+32 15:0 31:16 35:32'),
        (0x221c0500, 'MRC_HASH', 'MRC_HASH@55:0;FEC_124@62:56'),
        (0x221c0508, 'MRC_HASH', 'MRC_HASH@55:0;FEC_125@62:56'),
        (0x221c0510, 'MRC_HASH', 'MRC_HASH@55:0;FEC_126@62:56'),
        (0x221c0518, 'MRC_HASH', 'MRC_HASH@55:0;FEC_127@62:56'),
        (0x221c0520, 'MRC_HASH', 'MRC_HASH@55:0;FEC_128@62:56'),
        (0x221c0528, 'MRC_HASH', 'MRC_HASH@55:0;FEC_129@62:56'),
        (0x221c0530, 'MRC_HASH', 'MRC_HASH@55:0;FEC_130@62:56'),
        (0x221c0538, 'MRC_HASH', 'MRC_HASH@55:0;FEC_131@62:56'),
        (0x221c0540, 'MRC_HASH', 'MRC_HASH@55:0;FEC_132@62:56'),
        (0x221c0548, 'MRC_HASH', 'MRC_HASH@7:0;FEC_133@62:56'),
        (0x221c0550, 'OEM_PRODUCT_SEED', '55:0 62:56'),
        (0x221c0558, 'OEM_PRODUCT_SEED', '55:0 - 62:56'),
        (0x221c0560, 'OEM_PRODUCT_SEED', '15:0 - - 62:56'),
        (0x221c0fe0, 'OEM_SPARE_0', '63:0'),
        (0x221c0fe8, 'OEM_SPARE_0', '63:0'),
        (0x221c0ff0, 'OEM_SPARE_1', '63:0'),
        (0x221c0ff8, 'OEM_SPARE_1', '63:0'),
        (0x221c1000, 'OEM_SPARE_2', '63:0'),
        (0x221c1008, 'OEM_SPARE_2', '63:0'),
        (0x221c1010, 'OEM_SPARE_3', '63:0'),
        (0x221c1018, 'OEM_SPARE_3', '63:0'),
    ],
    '0xa005': [  # NETRANI / SM6450
        (0x221c0080, 'MRC', '17 18 19 20 21 22 23 24'),
        (0x221c0090, 'OEM_SECURITY_POLICY', '0 1 4 5 11 17:16 33 34 35 39:36'),
        (0x221c00d8, 'WRITE_PERMISSIONS', '5 7 8 9 10 12 16 24 25 30 31 32 33'),
        (0x221c00e0, 'READ_PERMISSIONS', '25'),
        (0x221c00e8, 'FUSE_REDUNDANCY_ENABLE', '24 25'),
        (0x221c00f0, 'DEBUG_DISABLE',
         '6 7 8 9 12 13 14 15 32 33 34 35 - - 38 39 40 41 42 43 44 - - - 48 49 50 51 52 53 54 ' +
         '55 56 57 59 21 22 25 26'),
        (0x221c0108, 'OEM_CONFIG', '0 1 2 3 4 9:5 10 11 13 14 15 16 18:17 19 22 23 - 28 30:29'),
        (0x221c0110, 'OEM_CONFIG', '+21 4 - - 12 13 - - 30 31 47:32 63:48 - - - 14 15'),
        (0x221c0118, 'OEM_CONFIG', '+32 15:0 31:16 35:32'),
        (0x221c0320, 'MRC_HASH', 'MRC_HASH@55:0;FEC_124@62:56'),
        (0x221c0328, 'MRC_HASH', 'MRC_HASH@55:0;FEC_125@62:56'),
        (0x221c0330, 'MRC_HASH', 'MRC_HASH@55:0;FEC_126@62:56'),
        (0x221c0338, 'MRC_HASH', 'MRC_HASH@55:0;FEC_127@62:56'),
        (0x221c0340, 'MRC_HASH', 'MRC_HASH@55:0;FEC_128@62:56'),
        (0x221c0348, 'MRC_HASH', 'MRC_HASH@55:0;FEC_129@62:56'),
        (0x221c0350, 'MRC_HASH', 'MRC_HASH@55:0;FEC_130@62:56'),
        (0x221c0358, 'MRC_HASH', 'MRC_HASH@55:0;FEC_131@62:56'),
        (0x221c0360, 'MRC_HASH', 'MRC_HASH@55:0;FEC_132@62:56'),
        (0x221c0368, 'MRC_HASH', 'MRC_HASH@7:0;FEC_133@62:56'),
        (0x221c0370, 'OEM_PRODUCT_SEED', '55:0 62:56'),
        (0x221c0378, 'OEM_PRODUCT_SEED', '55:0 - 62:56'),
        (0x221c0380, 'OEM_PRODUCT_SEED', '15:0 - - 62:56'),
        (0x221c0ca0, 'OEM_SPARE_0', '63:0'),
        (0x221c0ca8, 'OEM_SPARE_0', '63:0'),
        (0x221c0cb0, 'OEM_SPARE_1', '63:0'),
        (0x221c0cb8, 'OEM_SPARE_1', '63:0'),
        (0x221c0cc0, 'OEM_SPARE_2', '63:0'),
        (0x221c0cc8, 'OEM_SPARE_2', '63:0'),
        (0x221c0cd0, 'OEM_SPARE_3', '63:0'),
        (0x221c0cd8, 'OEM_SPARE_3', '63:0'),
    ],
    '0xa00c': [  # LANAI / SM8650
        (0x221c0090, 'OEM_SECURITY_POLICY', '0 1 4 5 11 17:16 33 34 35 39:36 2'),
        (0x221c00d8, 'WRITE_PERMISSIONS', '5 7 8 9 10 12 - 27 28 34 35'),
        (0x221c00e0, 'READ_PERMISSIONS', '28'),
        (0x221c00e8, 'FUSE_REDUNDANCY_ENABLE', '27 28'),
        (0x221c00f0, 'DEBUG_DISABLE',
         '6 - 8 9 12 13 - - 32 33 34 35 - - 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 ' +
         '55 56 57 59'),
        (0x221c0108, 'OEM_CONFIG', '0 1 2 3 4 9:5 - 11:10 13 14 15 16 18:17 19 22 23 27 28 30:29'),
        (0x221c0110, 'OEM_CONFIG', '+19 2:1 3 4 6 10 - - 16 17 30 - 47:32 63:48'),
        (0x221c0118, 'OEM_CONFIG', '+32 15:0 31:16 35:32 - - 40'),
        (0x221c0660, 'MRC_HASH', 'MRC_HASH@55:0;FEC_204@62:56'),
        (0x221c0668, 'MRC_HASH', 'MRC_HASH@55:0;FEC_205@62:56'),
        (0x221c0670, 'MRC_HASH', 'MRC_HASH@55:0;FEC_206@62:56'),
        (0x221c0678, 'MRC_HASH', 'MRC_HASH@55:0;FEC_207@62:56'),
        (0x221c0680, 'MRC_HASH', 'MRC_HASH@55:0;FEC_208@62:56'),
        (0x221c0688, 'MRC_HASH', 'MRC_HASH@55:0;FEC_209@62:56'),
        (0x221c0690, 'MRC_HASH', 'MRC_HASH@55:0;FEC_210@62:56'),
        (0x221c0698, 'MRC_HASH', 'MRC_HASH@55:0;FEC_211@62:56'),
        (0x221c06a0, 'MRC_HASH', 'MRC_HASH@55:0;FEC_212@62:56'),
        (0x221c06a8, 'MRC_HASH', 'MRC_HASH@7:0;FEC_213@62:56'),
        (0x221c06b0, 'OEM_PRODUCT_SEED', '55:0 - - - 62:56'),
        (0x221c06b8, 'OEM_PRODUCT_SEED', '55:0 - - - - 62:56'),
        (0x221c06c0, 'OEM_PRODUCT_SEED', '15:0 - - - - - 62:56'),
        (0x221c1340, 'OEM_SPARE_0', '63:0'),
        (0x221c1348, 'OEM_SPARE_0', '63:0'),
        (0x221c1350, 'OEM_SPARE_1', '63:0'),
        (0x221c1358, 'OEM_SPARE_1', '63:0'),
    ],
    '0xa010': [  # CLARENCE / SM4450
        (0x221c0080, 'MRC', '17 18 19 20 21 22 23 24'),
        (0x221c0090, 'OEM_SECURITY_POLICY', '0 1 4 5 11 17:16 33 34 35 39:36'),
        (0x221c00d8, 'WRITE_PERMISSIONS', '5 7 8 9 10 12 16 24 25 30 31 32 33'),
        (0x221c00e0, 'READ_PERMISSIONS', '25'),
        (0x221c00e8, 'FUSE_REDUNDANCY_ENABLE', '24 25'),
        (0x221c00f0, 'DEBUG_DISABLE',
         '6 - 8 9 12 13 14 15 32 33 34 35 - - 38 39 40 41 - - 44 - - - 48 49 50 51 52 53 54 55 ' +
         '56 57 59 21 22 25 26 27'),
        (0x221c0108, 'OEM_CONFIG', '0 1 2 3 4 9:5 10 11 13 14 15 16 18:17 19 22 23 - 28 30:29'),
        (0x221c0110, 'OEM_CONFIG', '+21 4 - - 12 13 - - 30 31 47:32 63:48 - - - 14 15'),
        (0x221c0118, 'OEM_CONFIG', '+32 15:0 31:16 35:32'),
        (0x221c0320, 'MRC_HASH', 'MRC_HASH@55:0;FEC_124@62:56'),
        (0x221c0328, 'MRC_HASH', 'MRC_HASH@55:0;FEC_125@62:56'),
        (0x221c0330, 'MRC_HASH', 'MRC_HASH@55:0;FEC_126@62:56'),
        (0x221c0338, 'MRC_HASH', 'MRC_HASH@55:0;FEC_127@62:56'),
        (0x221c0340, 'MRC_HASH', 'MRC_HASH@55:0;FEC_128@62:56'),
        (0x221c0348, 'MRC_HASH', 'MRC_HASH@55:0;FEC_129@62:56'),
        (0x221c0350, 'MRC_HASH', 'MRC_HASH@55:0;FEC_130@62:56'),
        (0x221c0358, 'MRC_HASH', 'MRC_HASH@55:0;FEC_131@62:56'),
        (0x221c0360, 'MRC_HASH', 'MRC_HASH@55:0;FEC_132@62:56'),
        (0x221c0368, 'MRC_HASH', 'MRC_HASH@7:0;FEC_133@62:56'),
        (0x221c0370, 'OEM_PRODUCT_SEED', '55:0 62:56'),
        (0x221c0378, 'OEM_PRODUCT_SEED', '55:0 - 62:56'),
        (0x221c0380, 'OEM_PRODUCT_SEED', '15:0 - - 62:56'),
        (0x221c0ca0, 'OEM_SPARE_0', '63:0'),
        (0x221c0ca8, 'OEM_SPARE_0', '63:0'),
        (0x221c0cb0, 'OEM_SPARE_1', '63:0'),
        (0x221c0cb8, 'OEM_SPARE_1', '63:0'),
        (0x221c0cc0, 'OEM_SPARE_2', '63:0'),
        (0x221c0cc8, 'OEM_SPARE_2', '63:0'),
        (0x221c0cd0, 'OEM_SPARE_3', '63:0'),
        (0x221c0cd8, 'OEM_SPARE_3', '63:0'),
    ],
    '0xa012': [  # PAKALA / SM8750
        (0x221c0090, 'OEM_SECURITY_POLICY', '0=0 1=1 4=1 5=1 11=1 17:16=0x3 33=1 34=1 35 39:36=0x0 2'),
        (0x221c0098, 'WRITE_PERMISSIONS', '5=1 6=1 7=1 8=1 9=1 14=1 - 26=1 27=1 33 34'),
        (0x221c00a0, 'READ_PERMISSIONS', '27=1'),
        (0x221c0150, 'OEM_CONFIG', '0 1 2 3 4 9:5 - 11:10 13 14 15 16 18:17 19 22 23 27 28=0 30:29'),
        (0x221c0158, 'OEM_CONFIG', '+19 2:1=0x0 3 4 6 10 - - 16 17 30=1 - 47:32=OEM_VALUE 63:48'),
        (0x221c0160, 'OEM_CONFIG', '+32 15:0 31:16 35:32=0xf - - 40'),
        (0x221c00a8, 'FUSE_REDUNDANCY_ENABLE', '26=1 27=1'),
        (0x221c00b0, 'DEBUG_DISABLE',
         '+3 9=1 12=1 13=1 - - 32=1 33=1 34=1 35=1 - - 38=1 39=1 40=1 41=1 42=1 43=1 44=1 45=1 ' +
         '46=1 47=1 - 49=1 50=1 51=1 52=1 53=1 54=1 55=1 56=1 57=1 59=1 - - - - - 21=1 22=1'),
        (0x221c07b0, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_204@62:56'),
        (0x221c07b8, 'MRC_HASH', 'MRC_HASH@55:0;FEC_205@62:56'),
        (0x221c07c0, 'MRC_HASH', 'MRC_HASH@55:0;FEC_206@62:56'),
        (0x221c07c8, 'MRC_HASH', 'MRC_HASH@55:0;FEC_207@62:56'),
        (0x221c07d0, 'MRC_HASH', 'MRC_HASH@55:0;FEC_208@62:56'),
        (0x221c07d8, 'MRC_HASH', 'MRC_HASH@55:0;FEC_209@62:56'),
        (0x221c07e0, 'MRC_HASH', 'MRC_HASH@55:0;FEC_210@62:56'),
        (0x221c07e8, 'MRC_HASH', 'MRC_HASH@55:0;FEC_211@62:56'),
        (0x221c07f0, 'MRC_HASH', 'MRC_HASH@55:0;FEC_212@62:56'),
        (0x221c07f8, 'MRC_HASH', 'MRC_HASH@7:0;FEC_213@62:56'),
        (0x221c0800, 'OEM_PRODUCT_SEED', '55:0=OEM_VALUE - - - 62:56'),
        (0x221c0808, 'OEM_PRODUCT_SEED', '55:0=OEM_VALUE - - - - 62:56'),
        (0x221c0810, 'OEM_PRODUCT_SEED', '15:0=OEM_VALUE - - - - - 62:56'),
        (0x221c17e8, 'OEM_SPARE_0', '63:0'),
        (0x221c17f0, 'OEM_SPARE_0', '63:0'),
        (0x221c17f8, 'OEM_SPARE_0', '63:0'),
        (0x221c1800, 'OEM_SPARE_1', '63:0'),
        (0x221c1808, 'OEM_SPARE_1', '63:0'),
    ],
    '0xa013': [  # PALAWAN / SM8635, SM7675
        (0x221c0090, 'OEM_SECURITY_POLICY', '+1 1=1 4=1 5=1 11=1 17:16=0x3 33=1 34=1 35 39:36=0x0 - 0=0 32=0'),
        (0x221c00d8, 'WRITE_PERMISSIONS', '5=1 7=1 8=1 9=1 10=1 12=1 - 27=1 28=1 34 35'),
        (0x221c00e0, 'READ_PERMISSIONS', '28=1'),
        (0x221c00e8, 'FUSE_REDUNDANCY_ENABLE', '27=1 28=1'),
        (0x221c00f0, 'DEBUG_DISABLE',
         '6=1 - - 9=1 12=1 13=1 - - 32=1 33=1 34=1 35=1 - - 38=1 39=1 40=1 41=1 42=1 43=1 44=1 ' +
         '45=1 46=1 47=1 48=1 49=1 50=1 51=1 52=1 53=1 54=1 55=1 56=1 57=1 59=1 21=1 22=1'),
        (0x221c0108, 'OEM_CONFIG', '0 1 2 3 4 9:5 - 11:10 13 14 15 16 18:17 19 22 23 - 28=0 30:29'),
        (0x221c0110, 'OEM_CONFIG', '+21 4 - - - - - - 30=1 - 47:32=OEM_VALUE 63:48'),
        (0x221c0118, 'OEM_CONFIG', '+32 15:0 31:16 35:32=0xf - - 40'),
        (0x221c0660, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_204@62:56'),
        (0x221c0668, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_205@62:56'),
        (0x221c0670, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_206@62:56'),
        (0x221c0678, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_207@62:56'),
        (0x221c0680, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_208@62:56'),
        (0x221c0688, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_209@62:56'),
        (0x221c0690, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_210@62:56'),
        (0x221c0698, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_211@62:56'),
        (0x221c06a0, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_212@62:56'),
        (0x221c06a8, 'MRC_HASH', 'MRC_HASH@7:0=OEM_VALUE;FEC_213@62:56'),
        (0x221c06b0, 'OEM_PRODUCT_SEED', '55:0=OEM_VALUE - - - 62:56'),
        (0x221c06b8, 'OEM_PRODUCT_SEED', '55:0=OEM_VALUE - - - - 62:56'),
        (0x221c06c0, 'OEM_PRODUCT_SEED', '15:0=OEM_VALUE - - - - - 62:56'),
        (0x221c1340, 'OEM_SPARE_0', '63:0'),
        (0x221c1348, 'OEM_SPARE_0', '63:0'),
        (0x221c1350, 'OEM_SPARE_1', '63:0'),
        (0x221c1358, 'OEM_SPARE_1', '63:0'),
    ],
    '0xa01b': [  # KAANAPALI / SM8850
        (0x221c0090, 'OEM_SECURITY_POLICY', '0=0 1=1 4=1 5=1 11=1 17:16=0x3 33=1 34=1 35 39:36=0x0 2'),
        (0x221c0098, 'WRITE_PERMISSIONS', '5=1 6=1 7=1 8=1 9=1 14=1 - 27=1 28=1 34 35'),
        (0x221c00a0, 'READ_PERMISSIONS', '28=1'),
        (0x221c00a8, 'FUSE_REDUNDANCY_ENABLE', '27=1 28=1'),
        (0x221c00b0, 'DEBUG_DISABLE',
         '+3 9=1 10=1 11=1 - - 12=1 13=1 35=1 36=1 - - 38=1 39=1 40=1 41=1 42=1 43=1 44=1 45=1 ' +
         '46=1 47=1 - 49=1 29=1 30=1 14=1 15=1 20=1 21=1 25=1 26=1 22=1 - - - - - 16=1 17=1 5=1 ' +
         '51=1 52=1 53=1'),
        (0x221c0158, 'OEM_CONFIG', '0 1 2 3 4 9:5 - 11:10 13 14 15 16 18:17 19 22 23 27 28=0 30:29'),
        (0x221c0160, 'OEM_CONFIG', '+19 2:1=0x0 3 4 6 10 - - 16 17 30=1 - 47:32=OEM_VALUE 63:48'),
        (0x221c0168, 'OEM_CONFIG', '+32 15:0 31:16 35:32=0xf - - 40'),
        (0x221c0840, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_204@62:56'),
        (0x221c0848, 'MRC_HASH', 'MRC_HASH@55:0;FEC_205@62:56'),
        (0x221c0850, 'MRC_HASH', 'MRC_HASH@55:0;FEC_206@62:56'),
        (0x221c0858, 'MRC_HASH', 'MRC_HASH@55:0;FEC_207@62:56'),
        (0x221c0860, 'MRC_HASH', 'MRC_HASH@55:0;FEC_208@62:56'),
        (0x221c0868, 'MRC_HASH', 'MRC_HASH@55:0;FEC_209@62:56'),
        (0x221c0870, 'MRC_HASH', 'MRC_HASH@55:0;FEC_210@62:56'),
        (0x221c0878, 'MRC_HASH', 'MRC_HASH@55:0;FEC_211@62:56'),
        (0x221c0880, 'MRC_HASH', 'MRC_HASH@55:0;FEC_212@62:56'),
        (0x221c0888, 'MRC_HASH', 'MRC_HASH@7:0;FEC_213@62:56'),
        (0x221c0890, 'OEM_PRODUCT_SEED', '55:0=OEM_VALUE - - - 62:56'),
        (0x221c0898, 'OEM_PRODUCT_SEED', '55:0=OEM_VALUE - - - - 62:56'),
        (0x221c08a0, 'OEM_PRODUCT_SEED', '15:0=OEM_VALUE - - - - - 62:56'),
        (0x221c1958, 'OEM_SPARE_0', '63:0'),
        (0x221c1960, 'OEM_SPARE_0', '63:0'),
        (0x221c1968, 'OEM_SPARE_0', '63:0'),
        (0x221c1970, 'OEM_SPARE_1', '63:0'),
        (0x221c1978, 'OEM_SPARE_1', '63:0'),
    ],
    '0xa022': [  # MOLOKAI / SM8845
        (0x221c0090, 'OEM_SECURITY_POLICY', '0=0 1=1 4=1 5=1 11=1 17:16=0x3 33=1 34=1 35 - 2'),
        (0x221c0098, 'WRITE_PERMISSIONS', '5=1 6=1 7=1 8=1 9=1 14=1 - 27=1 28=1 34 35'),
        (0x221c00a0, 'READ_PERMISSIONS', '28=1'),
        (0x221c00a8, 'FUSE_REDUNDANCY_ENABLE', '27=1 28=1'),
        (0x221c00b0, 'DEBUG_DISABLE',
         '+3 9=1 10=1 11=1 - - 12=1 13=1 35=1 36=1 - - 38=1 39=1 40=1 41=1 42=1 43=1 44=1 45=1 ' +
         '46=1 47=1 - 49=1 29=1 30=1 14=1 15=1 20=1 21=1 25=1 26=1 22=1 54=0 55=0 - - - 16=1 ' +
         '17=1 5=1 51=1 52=1 53=1'),
        (0x221c0158, 'OEM_CONFIG', '0 1 2 3 4 9:5 - 11:10 13 14 15 16 18:17 19 22 23 - 28=0 30:29'),
        (0x221c0160, 'OEM_CONFIG', '+21 4 - - - - - - 30=1 - 47:32=OEM_VALUE 63:48'),
        (0x221c0168, 'OEM_CONFIG', '+32 15:0 31:16 35:32=0xf - - 40'),
        (0x221c0840, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_204@62:56'),
        (0x221c0848, 'MRC_HASH', 'MRC_HASH@55:0;FEC_205@62:56'),
        (0x221c0850, 'MRC_HASH', 'MRC_HASH@55:0;FEC_206@62:56'),
        (0x221c0858, 'MRC_HASH', 'MRC_HASH@55:0;FEC_207@62:56'),
        (0x221c0860, 'MRC_HASH', 'MRC_HASH@55:0;FEC_208@62:56'),
        (0x221c0868, 'MRC_HASH', 'MRC_HASH@55:0;FEC_209@62:56'),
        (0x221c0870, 'MRC_HASH', 'MRC_HASH@55:0;FEC_210@62:56'),
        (0x221c0878, 'MRC_HASH', 'MRC_HASH@55:0;FEC_211@62:56'),
        (0x221c0880, 'MRC_HASH', 'MRC_HASH@55:0;FEC_212@62:56'),
        (0x221c0888, 'MRC_HASH', 'MRC_HASH@7:0;FEC_213@62:56'),
        (0x221c0890, 'OEM_PRODUCT_SEED', '55:0=OEM_VALUE - - - 62:56'),
        (0x221c0898, 'OEM_PRODUCT_SEED', '55:0=OEM_VALUE - - - - 62:56'),
        (0x221c08a0, 'OEM_PRODUCT_SEED', '15:0=OEM_VALUE - - - - - 62:56'),
        (0x221c1958, 'OEM_SPARE_0', '63:0'),
        (0x221c1960, 'OEM_SPARE_0', '63:0'),
        (0x221c1968, 'OEM_SPARE_0', '63:0'),
        (0x221c1970, 'OEM_SPARE_1', '63:0'),
        (0x221c1978, 'OEM_SPARE_1', '63:0'),
    ],
    '0xa023': [  # HAWI / SM8975
        (0x221c00a0, 'OEM_SECURITY_POLICY', '0=0 1=1 4=1 5=1 11=1 17:16=0x3 33=1 34=1 35=0 - 2'),
        (0x221c00a8, 'WRITE_PERMISSIONS', '5=1 6=1 7=1 8=1 9=1 14=1 - 28=1 29=1 35 36'),
        (0x221c00b0, 'READ_PERMISSIONS', '29=1 35=0 36=0'),
        (0x221c00b8, 'FUSE_REDUNDANCY_ENABLE', '28=1 29=1'),
        (0x221c00c0, 'DEBUG_DISABLE',
         '+3 9=1 10=1 11=1 - - 12=1 13=1 35=1 36=1 - - 38=1 39=1 40=1 41=1 42=1 43=1 44=1 45=1 ' +
         '46=1 47=1 - 49=1 29=1 30=1 14=1 15=1 20=1 - 25=1 26=1 - - - - - - 16=1 17=1 5=1 51=1 ' +
         '52=1 53=1 21=1 22=1 37=1'),
        (0x221c0168, 'OEM_CONFIG',
         '0 1 2 3 4 9:5 - 11:10 13 14 15 16 - 19 22 23 27 28=0 30:29 - - - - - - - - - - - - - ' +
         '- - - - - - 31'),
        (0x221c0170, 'OEM_CONFIG', '+19 2:1=0x0 3 4 6 10 - - 16 17 30=1 - 47:32=OEM_VALUE 63:48 - - - - - - - 11=0 20:18'),
        (0x221c0178, 'OEM_CONFIG', '+12 43:41 - - - - - - - - - - - - - - - - - - - 15:0 31:16 35:32=0xf - - 40'),
        (0x221c0800, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_204@62:56'),
        (0x221c0808, 'MRC_HASH', 'MRC_HASH@55:0;FEC_205@62:56'),
        (0x221c0810, 'MRC_HASH', 'MRC_HASH@55:0;FEC_206@62:56'),
        (0x221c0818, 'MRC_HASH', 'MRC_HASH@55:0;FEC_207@62:56'),
        (0x221c0820, 'MRC_HASH', 'MRC_HASH@55:0;FEC_208@62:56'),
        (0x221c0828, 'MRC_HASH', 'MRC_HASH@55:0;FEC_209@62:56'),
        (0x221c0830, 'MRC_HASH', 'MRC_HASH@55:0;FEC_210@62:56'),
        (0x221c0838, 'MRC_HASH', 'MRC_HASH@55:0;FEC_211@62:56'),
        (0x221c0840, 'MRC_HASH', 'MRC_HASH@55:0;FEC_212@62:56'),
        (0x221c0848, 'MRC_HASH', 'MRC_HASH@7:0;FEC_213@62:56'),
        (0x221c0850, 'OEM_PRODUCT_SEED', '55:0=OEM_VALUE - - - 62:56'),
        (0x221c0858, 'OEM_PRODUCT_SEED', '55:0=OEM_VALUE - - - - 62:56'),
        (0x221c0860, 'OEM_PRODUCT_SEED', '15:0=OEM_VALUE - - - - - 62:56'),
        (0x221c19c8, 'OEM_SPARE_0', '63:0'),
        (0x221c19d0, 'OEM_SPARE_0', '63:0'),
        (0x221c19d8, 'OEM_SPARE_0', '63:0'),
        (0x221c19e0, 'OEM_SPARE_1', '63:0'),
        (0x221c19e8, 'OEM_SPARE_1', '63:0'),
        (0x221c19f0, 'OEM_SPARE_1', '63:0'),
    ],
    '0xa02a': [  # MAILI / SM8950
        (0x221c00a0, 'OEM_SECURITY_POLICY', '0=0 1=1 4=1 5=1 11=1 17:16=0x3 33=1 34=1 35=0 - 2'),
        (0x221c00a8, 'WRITE_PERMISSIONS', '5=1 6=1 7=1 8=1 9=1 14=1 - 28=1 29=1 35 36'),
        (0x221c00b0, 'READ_PERMISSIONS', '29=1 35=0 36=0'),
        (0x221c00b8, 'FUSE_REDUNDANCY_ENABLE', '28=1 29=1'),
        (0x221c00c0, 'DEBUG_DISABLE',
         '+3 9=1 10=1 11=1 - - 12=1 13=1 35=1 36=1 - - 38=1 39=1 40=1 41=1 42=1 43=1 44=1 45=1 ' +
         '46=1 47=1 - 49=1 29=1 30=1 14=1 15=1 20=1 - 25=1 26=1 - 54=1 55=1 - - - 16=1 17=1 5=1 ' +
         '51=1 52=1 53=1 21=1 22=1 37=1'),
        (0x221c0168, 'OEM_CONFIG',
         '0 1 2 3 4 9:5 - 11:10 13 14 15 16 - 19 22 23 27 28=0 30:29 - - - - - - - - - - - - - ' +
         '- - - - - - 31'),
        (0x221c0170, 'OEM_CONFIG', '+19 2:1=0x0 3 4 6 10 - - 16 17 30=1 - 47:32=OEM_VALUE 63:48 - - - - - - - 11 20:18'),
        (0x221c0178, 'OEM_CONFIG', '+12 43:41 - - - - - - - - - - - - - - - - - - - 15:0 31:16 35:32=0xf - - 40'),
        (0x221c0800, 'MRC_HASH', 'MRC_HASH@55:0=OEM_VALUE;FEC_204@62:56'),
        (0x221c0808, 'MRC_HASH', 'MRC_HASH@55:0;FEC_205@62:56'),
        (0x221c0810, 'MRC_HASH', 'MRC_HASH@55:0;FEC_206@62:56'),
        (0x221c0818, 'MRC_HASH', 'MRC_HASH@55:0;FEC_207@62:56'),
        (0x221c0820, 'MRC_HASH', 'MRC_HASH@55:0;FEC_208@62:56'),
        (0x221c0828, 'MRC_HASH', 'MRC_HASH@55:0;FEC_209@62:56'),
        (0x221c0830, 'MRC_HASH', 'MRC_HASH@55:0;FEC_210@62:56'),
        (0x221c0838, 'MRC_HASH', 'MRC_HASH@55:0;FEC_211@62:56'),
        (0x221c0840, 'MRC_HASH', 'MRC_HASH@55:0;FEC_212@62:56'),
        (0x221c0848, 'MRC_HASH', 'MRC_HASH@7:0;FEC_213@62:56'),
        (0x221c0850, 'OEM_PRODUCT_SEED', '55:0=OEM_VALUE - - - 62:56'),
        (0x221c0858, 'OEM_PRODUCT_SEED', '55:0=OEM_VALUE - - - - 62:56'),
        (0x221c0860, 'OEM_PRODUCT_SEED', '15:0=OEM_VALUE - - - - - 62:56'),
        (0x221c19c8, 'OEM_SPARE_0', '63:0'),
        (0x221c19d0, 'OEM_SPARE_0', '63:0'),
        (0x221c19d8, 'OEM_SPARE_0', '63:0'),
        (0x221c19e0, 'OEM_SPARE_1', '63:0'),
        (0x221c19e8, 'OEM_SPARE_1', '63:0'),
        (0x221c19f0, 'OEM_SPARE_1', '63:0'),
    ],
    'msm8996': [
        (0x00070150, 'Read permissions',
         'Read permissions read disable@3;Write permissions read disable@4;' +
         'FEC enables read disable@5;Anti-rollback #1 read disable@6;' +
         'Anti-rollback #2 read disable@7;Anti-rollback #3 read disable@8;' +
         'Anti-rollback #4 read disable@9;OEM configuration read disable@10;' +
         'Public key hash 0 read disable@12;OEM image encryption key read disable@23;' +
         'OEM secure boot read disable@24;Secondary key derivation key read disable@26;' +
         'Image encryption key 1 read disable@29;Public key hash 1 read disable@30;' +
         'OEM Spare 31 read disable@31;OEM Spare 32 read disable@32;' +
         'OEM Spare 33 read disable@33;OEM Spare 34 read disable@34;' +
         'OEM Spare 35 read disable@35;OEM Spare 36 read disable@36;' +
         'OEM Spare 37 read disable@37;OEM Spare 38 read disable@38;' +
         'OEM Spare 39 read disable@39;OEM Spare 40 read disable@40;' +
         'OEM Spare 41 read disable@41;OEM Spare 42 read disable@42;' +
         'OEM Spare 43 read disable@43;OEM Spare 44 read disable@44'),
        (0x00070158, 'Write permissions',
         'Read permissions write disable@3;Write permissions write disable@4;' +
         'FEC enables write disable@5;Anti-Rollback #1 write disable@6;' +
         'Anti-Rollback #2 write disable@7;Anti-Rollback #3 write disable@8;' +
         'Anti-Rollback #4 write disable@9;OEM configuration write disable@10;' +
         'Public key hash 0 write disable@12;OEM image encryption key write disable@23;' +
         'OEM secure boot write disable@24;Secondary key derivation key write disable@26;' +
         'Image encryption key 1 write disable@29;Public key hash 1 write disable@30;' +
         'OEM Spare 31 write disable@31;OEM Spare 32 write disable@32;' +
         'OEM Spare 33 write disable@33;OEM Spare 34 write disable@34;' +
         'OEM Spare 35 write disable@35;OEM Spare 36 write disable@36;' +
         'OEM Spare 37 write disable@37;OEM Spare 38 write disable@38;' +
         'OEM Spare 39 write disable@39;OEM Spare 40 write disable@40;' +
         'OEM Spare 41 write disable@41;OEM Spare 42 write disable@42;' +
         'OEM Spare 43 write disable@43;OEM Spare 44 write disable@44'),
        (0x00070160, 'FEC enables',
         'OEM image encryption key FEC enable@23;OEM secure boot FEC enable@24;' +
         'Secondary key derivation key FEC enable@26;Image encryption key 1 FEC enable@29;' +
         'Public key hash 1 FEC enable@30'),
        (0x00070168, 'Anti–rollback',
         'XBL0[0]@0;XBL0[1]@1;XBL0[2]@2;XBL0[3]@3;XBL0[4]@4;XBL0[5]@5;XBL0[6]@6;XBL0[7]@7;' +
         'XBL0[8]@8;XBL0[9]@9;XBL0[10]@10;XBL0[11]@11;XBL0[12]@12;XBL0[13]@13;XBL0[14]@14;' +
         'XBL0[15]@15;XBL0[16]@16;XBL0[17]@17;XBL0[18]@18;XBL0[19]@19;XBL0[20]@20;XBL0[21]@21;' +
         'XBL0[22]@22;XBL0[23]@23;XBL0[24]@24;XBL0[25]@25;XBL0[26]@26;XBL0[27]@27;XBL0[28]@28;' +
         'XBL0[29]@29;XBL0[30]@30;XBL0[31]@31;XBL1[0]@32;XBL1[1]@33;XBL1[2]@34;XBL1[3]@35;' +
         'XBL1[4]@36;XBL1[5]@37;XBL1[6]@38;XBL1[7]@39;XBL1[8]@40;XBL1[9]@41;XBL1[10]@42;' +
         'XBL1[11]@43;XBL1[12]@44;XBL1[13]@45;XBL1[14]@46;XBL1[15]@47;XBL1[16]@48;XBL1[17]@49;' +
         'XBL1[18]@50;XBL1[19]@51;XBL1[20]@52;XBL1[21]@53;XBL1[22]@54;XBL1[23]@55;XBL1[24]@56;' +
         'XBL1[25]@57;XBL1[26]@58;XBL1[27]@59;XBL1[28]@60;XBL1[29]@61;XBL1[30]@62;XBL1[31]@63'),
        (0x00070170, 'Anti–rollback',
         'PIL_SUBSYSTEM_31_0[0]@0;PIL_SUBSYSTEM_31_0[1]@1;PIL_SUBSYSTEM_31_0[2]@2;' +
         'PIL_SUBSYSTEM_31_0[3]@3;PIL_SUBSYSTEM_31_0[4]@4;PIL_SUBSYSTEM_31_0[5]@5;' +
         'PIL_SUBSYSTEM_31_0[6]@6;PIL_SUBSYSTEM_31_0[7]@7;PIL_SUBSYSTEM_31_0[8]@8;' +
         'PIL_SUBSYSTEM_31_0[9]@9;PIL_SUBSYSTEM_31_0[10]@10;PIL_SUBSYSTEM_31_0[11]@11;' +
         'PIL_SUBSYSTEM_31_0[12]@12;PIL_SUBSYSTEM_31_0[13]@13;PIL_SUBSYSTEM_31_0[14]@14;' +
         'PIL_SUBSYSTEM_31_0[15]@15;PIL_SUBSYSTEM_31_0[16]@16;PIL_SUBSYSTEM_31_0[17]@17;' +
         'PIL_SUBSYSTEM_31_0[18]@18;PIL_SUBSYSTEM_31_0[19]@19;PIL_SUBSYSTEM_31_0[20]@20;' +
         'PIL_SUBSYSTEM_31_0[21]@21;PIL_SUBSYSTEM_31_0[22]@22;PIL_SUBSYSTEM_31_0[23]@23;' +
         'PIL_SUBSYSTEM_31_0[24]@24;PIL_SUBSYSTEM_31_0[25]@25;PIL_SUBSYSTEM_31_0[26]@26;' +
         'PIL_SUBSYSTEM_31_0[27]@27;PIL_SUBSYSTEM_31_0[28]@28;PIL_SUBSYSTEM_31_0[29]@29;' +
         'PIL_SUBSYSTEM_31_0[30]@30;PIL_SUBSYSTEM_31_0[31]@31;TZ[0]@32;TZ[1]@33;TZ[2]@34;' +
         'TZ[3]@35;TZ[4]@36;TZ[5]@37;TZ[6]@38;TZ[7]@39;TZ[8]@40;TZ[9]@41;TZ[10]@42;TZ[11]@43;' +
         'TZ[12]@44;TZ[13]@45;TZ[14]@46;TZ[15]@47;TZ[16]@48;RPM[0]@49;RPM[1]@50;RPM[2]@51;' +
         'RPM[3]@52;RPM[4]@53;RPM[5]@54;RPM[6]@55;RPM[7]@56'),
        (0x00070178, 'Anti–rollback',
         'SAFESWITCH[0]@0;SAFESWITCH[1]@1;SAFESWITCH[2]@2;SAFESWITCH[3]@3;SAFESWITCH[4]@4;' +
         'SAFESWITCH[5]@5;SAFESWITCH[6]@6;SAFESWITCH[7]@7;PIL_SUBSYSTEM_47_32[32]@8;' +
         'PIL_SUBSYSTEM_47_32[33]@9;PIL_SUBSYSTEM_47_32[34]@10;PIL_SUBSYSTEM_47_32[35]@11;' +
         'PIL_SUBSYSTEM_47_32[36]@12;PIL_SUBSYSTEM_47_32[37]@13;PIL_SUBSYSTEM_47_32[38]@14;' +
         'PIL_SUBSYSTEM_47_32[39]@15;PIL_SUBSYSTEM_47_32[40]@16;PIL_SUBSYSTEM_47_32[41]@17;' +
         'PIL_SUBSYSTEM_47_32[42]@18;PIL_SUBSYSTEM_47_32[43]@19;PIL_SUBSYSTEM_47_32[44]@20;' +
         'PIL_SUBSYSTEM_47_32[45]@21;PIL_SUBSYSTEM_47_32[46]@22;PIL_SUBSYSTEM_47_32[47]@23;' +
         'RPMB_KEY_PROVISIONED@24;TQS_HASH_ACTIVE[0]@25;TQS_HASH_ACTIVE[1]@26;' +
         'TQS_HASH_ACTIVE[2]@27;TQS_HASH_ACTIVE[3]@28;TQS_HASH_ACTIVE[4]@29;HYPERVISOR[0]@32;' +
         'HYPERVISOR[1]@33;HYPERVISOR[2]@34;HYPERVISOR[3]@35;HYPERVISOR[4]@36;HYPERVISOR[5]@37;' +
         'HYPERVISOR[6]@38;HYPERVISOR[7]@39;HYPERVISOR[8]@40;HYPERVISOR[9]@41;HYPERVISOR[10]@42;' +
         'HYPERVISOR[11]@43;DEBUG_POLICY[0]@44;DEBUG_POLICY[1]@45;DEBUG_POLICY[2]@46;' +
         'DEBUG_POLICY[3]@47;DEBUG_POLICY[4]@48;DEVICE_CFG[0]@49;DEVICE_CFG[1]@50;' +
         'DEVICE_CFG[2]@51;DEVICE_CFG[3]@52;DEVICE_CFG[4]@53;DEVICE_CFG[5]@54;DEVICE_CFG[6]@55;' +
         'DEVICE_CFG[7]@56;DEVICE_CFG[8]@57;DEVICE_CFG[9]@58;DEVICE_CFG[10]@59'),
        (0x00070180, 'Anti–rollback',
         'MBA[0]@0;MBA[1]@1;MBA[2]@2;MBA[3]@3;MBA[4]@4;MBA[5]@5;MBA[6]@6;MBA[7]@7;MBA[8]@8;' +
         'MBA[9]@9;MBA[10]@10;MBA[11]@11;MBA[12]@12;MBA[13]@13;MBA[14]@14;MBA[15]@15;MSS[0]@16;' +
         'MSS[1]@17;MSS[2]@18;MSS[3]@19;MSS[4]@20;MSS[5]@21;MSS[6]@22;MSS[7]@23;MSS[8]@24;' +
         'MSS[9]@25;MSS[10]@26;MSS[11]@27;MSS[12]@28;MSS[13]@29;MSS[14]@30;MSS[15]@31'),
        (0x00070188, 'OEM config',
         'E_DLOAD_DISABLE@0;ENUM_TIMEOUT@1;FORCE_DLOAD_DISABLE@2;FAST_BOOT[0]@5;FAST_BOOT[1]@6;' +
         'FAST_BOOT[2]@7;FAST_BOOT[3]@8;FAST_BOOT[4]@9;SW_FUSE_PROG_DISABLE@12;' +
         'SPDM_SECURE_MODE@13;WDOG_EN@14;PBL_LOG_DISABLE@15;IMAGE_ENCRYPTION_ENABLE@19;' +
         'DISABLE_ROT_TRANSFER@20;SW_ROT_USE_SERIAL_NUM@21;USB_SS_DISABLE@22;' +
         'APPS_HASH_INTEGRITY_CHECK_DISABLE@23;MSS_HASH_INTEGRITY_CHECK_DISABLE@24;' +
         'DEBUG_POLICY_DISABLE@28;ALL_DEBUG_DISABLE@29;SSC_Q6_ETM_DISABLE@37;' +
         'RPM_DAPEN_DISABLE@38;DAP_DEVICEEN_DISABLE@39;APPS0_DBGEN_DISABLE@40;' +
         'DAP_DBGEN_DISABLE@42;LPASS_DBGEN_DISABLE@43;WCSS_DBGEN_DISABLE@44;' +
         'RPM_DBGEN_DISABLE@45;SSC_DBGEN_DISABLE@47;SSC_Q6_DBGEN_DISABLE@48;' +
         'VENUS_0_DBGEN_DISABLE@49;A5x_ISDB_DBGEN_DISABLE@50;GSS_A5_DBGEN_DISABLE@51;' +
         'MSS_DBGEN_DISABLE@52;APPS0_NIDEN_DISABLE@53;DAP_NIDEN_DISABLE@55;' +
         'LPASS_NIDEN_DISABLE@56;WCSS_NIDEN_DISABLE@57;RPM_NIDEN_DISABLE@58;' +
         'SSC_NIDEN_DISABLE@60;GSS_A5_NIDEN_DISABLE@61;MSS_NIDEN_DISABLE@62;' +
         'APPS0_SPNIDEN_DISABLE@63'),
        (0x00070190, 'OEM config',
         'DAP_SPNIDEN_DISABLE@1;SSC_SPNIDEN_DISABLE@3;GSS_A5_SPNIDEN_DISABLE@4;' +
         'APPS0_SPIDEN_DISABLE@5;DAP_SPIDEN_DISABLE@7;SSC_SPIDEN_DISABLE@9;' +
         'GSS_A5_SPIDEN_DISABLE@10;SPARE_REG31_SECURE@16;SPARE_REG32_SECURE@17;' +
         'SPARE_REG33_SECURE@18;SPARE_REG34_SECURE@19;SPARE_REG35_SECURE@20;' +
         'SPARE_REG36_SECURE@21;SPARE_REG37_SECURE@22;SPARE_REG38_SECURE@23;' +
         'SPARE_REG39_SECURE@24;SPARE_REG40_SECURE@25;SPARE_REG41_SECURE@26;' +
         'SPARE_REG42_SECURE@27;SPARE_REG43_SECURE@28;SPARE_REG44_SECURE@29;OEM_HW_ID[0]@32;' +
         'OEM_HW_ID[1]@33;OEM_HW_ID[2]@34;OEM_HW_ID[3]@35;OEM_HW_ID[4]@36;OEM_HW_ID[5]@37;' +
         'OEM_HW_ID[6]@38;OEM_HW_ID[7]@39;OEM_HW_ID[8]@40;OEM_HW_ID[9]@41;OEM_HW_ID[10]@42;' +
         'OEM_HW_ID[11]@43;OEM_HW_ID[12]@44;OEM_HW_ID[13]@45;OEM_HW_ID[14]@46;OEM_HW_ID[15]@47;' +
         'OEM_PRODUCT_ID[0]@48;OEM_PRODUCT_ID[1]@49;OEM_PRODUCT_ID[2]@50;OEM_PRODUCT_ID[3]@51;' +
         'OEM_PRODUCT_ID[4]@52;OEM_PRODUCT_ID[5]@53;OEM_PRODUCT_ID[6]@54;OEM_PRODUCT_ID[7]@55;' +
         'OEM_PRODUCT_ID[8]@56;OEM_PRODUCT_ID[9]@57;OEM_PRODUCT_ID[10]@58;OEM_PRODUCT_ID[11]@59;' +
         'OEM_PRODUCT_ID[12]@60;OEM_PRODUCT_ID[13]@61;OEM_PRODUCT_ID[14]@62;' +
         'OEM_PRODUCT_ID[15]@63'),
        (0x00070198, 'OEM config',
         'PERIPH_PID[0]@0;PERIPH_PID[1]@1;PERIPH_PID[2]@2;PERIPH_PID[3]@3;PERIPH_PID[4]@4;' +
         'PERIPH_PID[5]@5;PERIPH_PID[6]@6;PERIPH_PID[7]@7;PERIPH_PID[8]@8;PERIPH_PID[9]@9;' +
         'PERIPH_PID[10]@10;PERIPH_PID[11]@11;PERIPH_PID[12]@12;PERIPH_PID[13]@13;' +
         'PERIPH_PID[14]@14;PERIPH_PID[15]@15;PERIPH_VID[0]@16;PERIPH_VID[1]@17;' +
         'PERIPH_VID[2]@18;PERIPH_VID[3]@19;PERIPH_VID[4]@20;PERIPH_VID[5]@21;PERIPH_VID[6]@22;' +
         'PERIPH_VID[7]@23;PERIPH_VID[8]@24;PERIPH_VID[9]@25;PERIPH_VID[10]@26;' +
         'PERIPH_VID[11]@27;PERIPH_VID[12]@28;PERIPH_VID[13]@29;PERIPH_VID[14]@30;' +
         'PERIPH_VID[15]@31;ANTI_ROLLBACK_FEATURE_EN[0]@32;ANTI_ROLLBACK_FEATURE_EN[1]@33;' +
         'ANTI_ROLLBACK_FEATURE_EN[2]@34;ANTI_ROLLBACK_FEATURE_EN[3]@35;' +
         'ANTI_ROLLBACK_FEATURE_EN[4]@36;ANTI_ROLLBACK_FEATURE_EN[5]@37;' +
         'ANTI_ROLLBACK_FEATURE_EN[6]@38;ANTI_ROLLBACK_FEATURE_EN[7]@39'),
        (0x00070378, 'OEM secure boot',
         'OEM_SECURE_BOOT1_ROM_PK_HASH_IDX0@0;OEM_SECURE_BOOT1_ROM_PK_HASH_IDX1@1;' +
         'OEM_SECURE_BOOT1_ROM_PK_HASH_IDX2@2;OEM_SECURE_BOOT1_ROM_PK_HASH_IDX3@3;' +
         'OEM_SECURE_BOOT1_PK_HASH_IN_FUSE@4;OEM_SECURE_BOOT1_AUTH_EN@5;' +
         'OEM_SECURE_BOOT1_USE_SERIAL_NUM@6;OEM_SECURE_BOOT2_ROM_PK_HASH_IDX0@8;' +
         'OEM_SECURE_BOOT2_ROM_PK_HASH_IDX1@9;OEM_SECURE_BOOT2_ROM_PK_HASH_IDX2@10;' +
         'OEM_SECURE_BOOT2_ROM_PK_HASH_IDX3@11;OEM_SECURE_BOOT2_PK_HASH_IN_FUSE@12;' +
         'OEM_SECURE_BOOT2_AUTH_EN@13;OEM_SECURE_BOOT2_USE_SERIAL_NUM@14;' +
         'OEM_SECURE_BOOT3_ROM_PK_HASH_IDX0@16;OEM_SECURE_BOOT3_ROM_PK_HASH_IDX1@17;' +
         'OEM_SECURE_BOOT3_ROM_PK_HASH_IDX2@18;OEM_SECURE_BOOT3_ROM_PK_HASH_IDX3@19;' +
         'OEM_SECURE_BOOT3_PK_HASH_IN_FUSE@20;OEM_SECURE_BOOT3_AUTH_EN@21;' +
         'OEM_SECURE_BOOT3_USE_SERIAL_NUM@22;OEM_SECURE_BOOT4_ROM_PK_HASH_IDX0@24;' +
         'OEM_SECURE_BOOT4_ROM_PK_HASH_IDX1@25;OEM_SECURE_BOOT4_ROM_PK_HASH_IDX2@26;' +
         'OEM_SECURE_BOOT4_ROM_PK_HASH_IDX3@27;OEM_SECURE_BOOT4_PK_HASH_IN_FUSE@28;' +
         'OEM_SECURE_BOOT4_AUTH_EN@29;OEM_SECURE_BOOT4_USE_SERIAL_NUM@30;' +
         'OEM_SECURE_BOOT5_ROM_PK_HASH_IDX0@32;OEM_SECURE_BOOT5_ROM_PK_HASH_IDX1@33;' +
         'OEM_SECURE_BOOT5_ROM_PK_HASH_IDX2@34;OEM_SECURE_BOOT5_ROM_PK_HASH_IDX3@35;' +
         'OEM_SECURE_BOOT5_PK_HASH_IN_FUSE@36;OEM_SECURE_BOOT5_AUTH_EN@37;' +
         'OEM_SECURE_BOOT5_USE_SERIAL_NUM@38;OEM_SECURE_BOOT6_ROM_PK_HASH_IDX0@40;' +
         'OEM_SECURE_BOOT6_ROM_PK_HASH_IDX1@41;OEM_SECURE_BOOT6_ROM_PK_HASH_IDX2@42;' +
         'OEM_SECURE_BOOT6_ROM_PK_HASH_IDX3@43;OEM_SECURE_BOOT6_PK_HASH_IN_FUSE@44;' +
         'OEM_SECURE_BOOT6_AUTH_EN@45;OEM_SECURE_BOOT6_USE_SERIAL_NUM@46;' +
         'OEM_SECURE_BOOT7_ROM_PK_HASH_IDX0@48;OEM_SECURE_BOOT7_ROM_PK_HASH_IDX1@49;' +
         'OEM_SECURE_BOOT7_ROM_PK_HASH_IDX2@50;OEM_SECURE_BOOT7_ROM_PK_HASH_IDX3@51;' +
         'OEM_SECURE_BOOT7_PK_HASH_IN_FUSE@52;OEM_SECURE_BOOT7_AUTH_EN@53;' +
         'OEM_SECURE_BOOT7_USE_SERIAL_NUM@54;FEC bit@56;FEC bit@57;FEC bit@58;FEC bit@59;' +
         'FEC bit@60;FEC bit@61;FEC bit@62;Reserved@63'),
        (0x00070380, 'OEM secure boot',
         'OEM_SECURE_BOOT8_ROM_PK_HASH_IDX0@0;OEM_SECURE_BOOT8_ROM_PK_HASH_IDX1@1;' +
         'OEM_SECURE_BOOT8_ROM_PK_HASH_IDX2@2;OEM_SECURE_BOOT8_ROM_PK_HASH_IDX3@3;' +
         'OEM_SECURE_BOOT8_PK_HASH_IN_FUSE@4;OEM_SECURE_BOOT8_AUTH_EN@5;' +
         'OEM_SECURE_BOOT8_USE_SERIAL_NUM@6;OEM_SECURE_BOOT9_ROM_PK_HASH_IDX0@8;' +
         'OEM_SECURE_BOOT9_ROM_PK_HASH_IDX1@9;OEM_SECURE_BOOT9_ROM_PK_HASH_IDX2@10;' +
         'OEM_SECURE_BOOT9_ROM_PK_HASH_IDX3@11;OEM_SECURE_BOOT9_PK_HASH_IN_FUSE@12;' +
         'OEM_SECURE_BOOT9_AUTH_EN@13;OEM_SECURE_BOOT9_USE_SERIAL_NUM@14;' +
         'OEM_SECURE_BOOT10_ROM_PK_HASH_IDX0@16;OEM_SECURE_BOOT10_ROM_PK_HASH_IDX1@17;' +
         'OEM_SECURE_BOOT10_ROM_PK_HASH_IDX2@18;OEM_SECURE_BOOT10_ROM_PK_HASH_IDX3@19;' +
         'OEM_SECURE_BOOT10_PK_HASH_IN_FUSE@20;OEM_SECURE_BOOT10_AUTH_EN@21;' +
         'OEM_SECURE_BOOT10_USE_SERIAL_NUM@22;OEM_SECURE_BOOT11_ROM_PK_HASH_IDX0@24;' +
         'OEM_SECURE_BOOT11_ROM_PK_HASH_IDX1@25;OEM_SECURE_BOOT11_ROM_PK_HASH_IDX2@26;' +
         'OEM_SECURE_BOOT11_ROM_PK_HASH_IDX3@27;OEM_SECURE_BOOT11_PK_HASH_IN_FUSE@28;' +
         'OEM_SECURE_BOOT11_AUTH_EN@29;OEM_SECURE_BOOT11_USE_SERIAL_NUM@30;' +
         'OEM_SECURE_BOOT12_ROM_PK_HASH_IDX0@32;OEM_SECURE_BOOT12_ROM_PK_HASH_IDX1@33;' +
         'OEM_SECURE_BOOT12_ROM_PK_HASH_IDX2@34;OEM_SECURE_BOOT12_ROM_PK_HASH_IDX3@35;' +
         'OEM_SECURE_BOOT12_PK_HASH_IN_FUSE@36;OEM_SECURE_BOOT12_AUTH_EN@37;' +
         'OEM_SECURE_BOOT12_USE_SERIAL_NUM@38;OEM_SECURE_BOOT13_ROM_PK_HASH_IDX0@40;' +
         'OEM_SECURE_BOOT13_ROM_PK_HASH_IDX1@41;OEM_SECURE_BOOT13_ROM_PK_HASH_IDX2@42;' +
         'OEM_SECURE_BOOT13_ROM_PK_HASH_IDX3@43;OEM_SECURE_BOOT13_PK_HASH_IN_FUSE@44;' +
         'OEM_SECURE_BOOT13_AUTH_EN@45;OEM_SECURE_BOOT13_USE_SERIAL_NUM@46;' +
         'OEM_SECURE_BOOT14_ROM_PK_HASH_IDX0@48;OEM_SECURE_BOOT14_ROM_PK_HASH_IDX1@49;' +
         'OEM_SECURE_BOOT14_ROM_PK_HASH_IDX2@50;OEM_SECURE_BOOT14_ROM_PK_HASH_IDX3@51;' +
         'OEM_SECURE_BOOT14_PK_HASH_IN_FUSE@52;OEM_SECURE_BOOT14_AUTH_EN@53;' +
         'OEM_SECURE_BOOT14_USE_SERIAL_NUM@54;FEC bit@56;FEC bit@57;FEC bit@58;FEC bit@59;' +
         'FEC bit@60;FEC bit@61;FEC bit@62;Reserved@63'),
    ],
}

def _bit_key(bits):
    """sort key for a '31' or '17:16' bit spec"""
    lo, _, hi = bits.partition(':')
    return (int(hi or lo), int(lo))

def _expand_fuse_rows():
    """FUSE_FIELDS + FUSE_ROWS -> {soc: [(address, region, [(name, bits, rec)])]}."""
    out = {}
    for soc, rows in FUSE_ROWS.items():
        table = []
        for addr, region, spec in rows:
            fuses = []
            if region in FUSE_FIELDS:
                # one token per field name; zip stops at the shorter one, which
                # is how trailing absent fields can be left off
                toks = spec.split()
                off = int(toks.pop(0)[1:]) if toks and toks[0][0] == '+' else 0
                for name, tok in zip(FUSE_FIELDS[region].split(';')[off:], toks):
                    if tok == '-':
                        continue
                    bits, eq, rec = tok.partition('=')
                    fuses.append((name, bits, rec if eq else None))
                fuses.sort(key=lambda f: _bit_key(f[1]))
            else:
                # region with nothing to share: names stay inline
                for item in (spec.split(';') if spec else ()):
                    name, _, rest = item.partition('@')
                    bits, eq, rec = rest.partition('=')
                    fuses.append((name, bits, rec if eq else None))
            table.append((addr, region, fuses))
        out[soc] = table
    return out

FUSE_TABLES = _expand_fuse_rows()


# one per-soc view over the built-in tables, shaped like load_security_profiles()
# output, so built-in and --security-profile share one lookup and an xml can
# override a single key without hiding the built-ins for the rest.
def _builtin_soc_profiles():
    out = {}
    for soc, vectors in DEFAULT_DEBUG_OPTIONS.items():
        out.setdefault(soc, {}).update(vectors)
    for soc, rows in FUSE_TABLES.items():
        out.setdefault(soc, {})['fuse_table'] = rows
    for soc, ids in SW_ID_SOC.items():
        out.setdefault(soc, {})['sw_ids'] = ids
    for names in (SOC_NAMES, SOC_VERS_NAMES):
        for soc, chipset in names.items():
            out.setdefault(soc, {})['name'] = chipset
    return out

SOC_PROFILES = _builtin_soc_profiles()

def is_sec_dat(data):
    if len(data) < 12:
        return False
    m1, m2 = struct.unpack_from('<II', data, 0)
    return m1 == SECDAT_MAGIC1 and m2 == SECDAT_MAGIC2

SECDAT_ENTRY = 20            # <IIIII> region_type, address, lsb, msb, operation

def _secdat_entries(data, off, count, what="fuse"):
    """read `count` fuse entries at `off`, clamped to what the file actually holds.
    a truncated or corrupt sec.dat used to raise struct.error out of the tool."""
    if off < 0 or off > len(data):
        print(c(RED, f"  {what} entries start at 0x{off:x}, past end of file"
                     f" (0x{len(data):x})."))
        return [], len(data)
    fits = (len(data) - off) // SECDAT_ENTRY
    if count > fits:
        print(c(RED, f"  Truncated: header declares {count} {what} entries,"
                     f" only {fits} fit in the file."))
        count = fits
    entries = [struct.unpack_from('<IIIII', data, off + i * SECDAT_ENTRY) for i in range(count)]
    return entries, off + count * SECDAT_ENTRY

def _secdat_at(data, off, size, what):
    """true when `size` bytes are really there; reports it once if not"""
    if off >= 0 and off + size <= len(data):
        return True
    print(c(RED, f"  Truncated: {what} needs {size} bytes at 0x{off:x},"
                 f" file ends at 0x{len(data):x}."))
    return False

def _fuse_rows(entries, region_map, op_map):
    rows = [('Index', 'Region Type', 'MSB', 'LSB', 'Operation', 'Address')]
    for i, (rt, addr, lsb, msb, op) in enumerate(entries):
        rows.append((str(i), str(region_map.get(rt, rt)), hexs(msb), f"{lsb:x}",
                     str(op_map.get(op, op)), hexs(addr)))
    return rows

def _augment_fuse_rows(entries, fuse_rows):
    # decode each blown value (lsb | msb<<32) to the named fuses it sets, using the
    # fuse-blow table for this soc; only fuses with a nonzero value are listed
    addr_map = {addr: (region, fuses) for addr, region, fuses in fuse_rows}
    rows = [('Region', 'Address', 'Bits', 'Fuse Name', 'Value')]
    for rt, addr, lsb, msb, op in entries:
        hit = addr_map.get(addr)
        if not hit:
            continue
        region, fuses = hit
        val = lsb | (msb << 32)
        for name, bits, rec in fuses:
            if ':' in bits:
                hi, lo = (int(x) for x in bits.split(':'))
                v = (val >> lo) & ((1 << (hi - lo + 1)) - 1)
                if not v:
                    continue
                vs, bs = hexs(v), f"{hi}:{lo}"
            else:
                b = int(bits); v = (val >> b) & 1
                if not v:
                    continue
                vs, bs = '1', str(b)
            rows.append((region, hexs(addr), bs, name, vs))
    return rows if len(rows) > 1 else None

def _autodetect_fuse_rows(entries):
    # no soc match (standalone sec.dat): pick a built-in table iff exactly one has
    # addresses that overlap the entries (msm8996 0x70xxx vs tme 0x221cxxxx are distinct)
    addrs = {addr for _, addr, _, _, _ in entries}
    hits = [rows for rows in FUSE_TABLES.values() if any(a in addrs for a, _, _ in rows)]
    return (hits[0], 'built-in table') if len(hits) == 1 else (None, None)

def _print_fuse_augmented(entries, fuse_rows, src):
    if not entries:
        return
    if not fuse_rows:
        fuse_rows, src = _autodetect_fuse_rows(entries)
    if not fuse_rows:
        section("Decoded Fuses")
        print(c(YELLOW, "  Fuse-name decode not supported for this SoC."))
        print(f"  {DIM}Provide --security-profile <soc_security_profile.xml> to name the fuses.{RESET}")
        return
    rows = _augment_fuse_rows(entries, fuse_rows)
    if not rows:
        return
    section("Decoded Fuses (what this file blows)")
    print(f"  {DIM}(fuse names from {src}; only nonzero-value fuses listed){RESET}")
    print(_render_table(rows))

def _read_secdat_segment(data, seg_off, seg_type, fuse_rows=None, src=None):
    # segment = fuse header (version, size, count, reserved) + count fuse entries
    section(f"{seg_type} Segment Header")
    if not _secdat_at(data, seg_off, 28, f"{seg_type} segment header"):
        return len(data)
    ver, fsize, fcount = struct.unpack_from('<III', data, seg_off)
    field("Version", ver)
    field("Total Fuse Entries Size", f"{fsize} (bytes)")
    field("Number of Fuse Entries", fcount)
    entries, off = _secdat_entries(data, seg_off + 28, fcount, seg_type)
    if entries:
        section(f"{seg_type} Segment Entries")
        print(_render_table(_fuse_rows(entries, SECDAT_REGION_V1, SECDAT_OP_V1)))
        _print_fuse_augmented(entries, fuse_rows, src)
    return off

def _secdat_footer(data, off):
    section("Sec Dat Footer")
    if not _secdat_at(data, off, 32, "footer"):
        return
    field("Footer", struct.unpack_from('<32s', data, off)[0].hex())

def print_sec_dat(data, fuse_rows=None, src=None):
    m1, m2, ver = struct.unpack_from('<III', data, 0)
    section("Sec Dat Header")
    field("Magic 1", hexs(m1)); field("Magic 2", hexs(m2)); field("Version", ver)
    if ver == 3:
        if not _secdat_at(data, 12, 4, "v3 entry count"):
            return
        fcount = struct.unpack_from('<I', data, 12)[0]
        field("Number of Fuse Entries", fcount)
        entries, off = _secdat_entries(data, 16, fcount)
        section("Fuse Entries")
        print(_render_table(_fuse_rows(entries, SECDAT_REGION_V3, SECDAT_OP_V3)))
        _print_fuse_augmented(entries, fuse_rows, src)
        return
    if ver == 2:
        if not _secdat_at(data, 12, 24, "v2 header"):
            return
        sz, info, num_seg = struct.unpack_from('<I16sI', data, 12)
        field("Sec Dat Data Size", f"{sz} (bytes)")
        field("Info", info.rstrip(b'\x00').decode('latin1'))
        field("Number of Segments", num_seg)
        fits = max(0, (len(data) - 48)) // 8
        if num_seg > fits:
            print(c(RED, f"  Truncated: header declares {num_seg} segments,"
                         f" only {fits} fit in the file."))
            num_seg = fits
        seg_hdrs = []
        off = 48
        for _ in range(num_seg):
            so, st, attr = struct.unpack_from('<IHH', data, off); off += 8
            seg_hdrs.append((so, st, attr))
        section("Segment Headers")
        rows = [('Index', 'Offset', 'Type')]
        for i, (so, st, attr) in enumerate(seg_hdrs):
            rows.append((str(i), hexs(so), str(SECDAT_SEG_TYPE.get(st, st))))
        print(_render_table(rows))
        end = off
        for so, st, attr in seg_hdrs:
            # the footer follows the last segment to end, not the last one listed
            end = max(end, _read_secdat_segment(data, so, SECDAT_SEG_TYPE.get(st, st),
                                                fuse_rows, src))
        _secdat_footer(data, end)
        return
    if ver == 1:
        if not _secdat_at(data, 12, 36, "v1 header"):
            return
        sz, info, _res = struct.unpack_from('<I16s16s', data, 12)
        field("Sec Dat Data Size", f"{sz} (bytes)")
        field("Info", info.rstrip(b'\x00').decode('latin1'))
        off = 48
        if sz != 32:
            off = _read_secdat_segment(data, off, 'Efuse', fuse_rows, src)
        _secdat_footer(data, off)
        return
    print(c(YELLOW, f"  sec dat version {ver} not structured here."))

def _hashseg_soc(seg):
    # first soc hw version from a v7/v8 hash table segment's qti/oem metadata
    try:
        _res, ver, cms, qms, oms = struct.unpack_from('<IIIII', seg, 0)
    except (struct.error, OverflowError, ValueError):
        return None
    if ver == 6:
        qm, om = mbn_v6_meta(seg)
        return v6_meta_soc(om) or v6_meta_soc(qm)
    hdr = {7: 40, 8: 56}.get(ver)
    if hdr is None:
        return None
    fmt = '<' + 'IIII' + 'I' * NUM_SOC_HW_VERS + 'II' + 'Q' * NUM_SERIALS + 'IIIII' + '64s' + 'I'
    for moff, msz in ((hdr + cms, qms), (hdr + cms + qms, oms)):
        if msz >= 224 and len(seg) >= moff + 224:
            v = struct.unpack_from(fmt, seg, moff)
            soc = [x for x in v[4:4 + NUM_SOC_HW_VERS] if x]
            if soc:
                return hexs(soc[0]).lower()
    return None

def _fuse_rows_for(soc, profiles):
    # merged per-soc table: built-ins with any --security-profile xml layered on
    prof = profiles or SOC_PROFILES
    d = prof.get(soc) or {}
    if d.get('fuse_table'):
        from_xml = 'fuse_table' in d.get('xml_keys', ())
        return d['fuse_table'], 'security profile' if from_xml else 'built-in table'
    # no soc match (e.g. standalone sec.dat): only a passed profile may stand in
    for d in prof.values():
        if d.get('fuse_table') and 'fuse_table' in d.get('xml_keys', ()):
            return d['fuse_table'], 'security profile'
    return None, None

def print_summary(data, all_roots):
    header("SUMMARY")
    print(f"  {DIM}Made by Littlenine Ennea{RESET}")
    section("File")
    field("Total size", f"0x{len(data):x}  ({len(data):,} bytes)")
    field("Entropy", f"{_entropy(data):.4f} bits/byte")
    if data[-0x200:].count(b'\xff') > 0x100:
        field("Tail content", "Flash erase padding (0xFF)")

    if IMAGE_META:
        section("Platform Binding (what the signature locks this image to)")
        for m in dict.fromkeys(IMAGE_META):                 # distinct, in order
            if len(set(IMAGE_META)) > 1:
                print(f"\n  {BOLD}{m.authority} metadata{RESET}")
            if m.socs:
                label = m.soc_label + ("" if len(m.socs) == 1 else "s")
                field(label, " and ".join(hexs(x) for x in m.socs), soc_names(m.socs))
            field("OEM ID", hexs(m.oem_id))
            if m.oem_prod is not None:
                field("OEM Product ID", hexs(m.oem_prod))
            field("Anti-Rollback Version", hexs(m.arb))
            if m.oem_lc is not None:
                field("OEM Lifecycle State", OEM_LIFECYCLE.get(m.oem_lc, hexs(m.oem_lc)))
            if m.jtag:
                field("JTAG ID", hexs(m.jtag))
            if m.serials:
                field("Serial Number" if len(m.serials) == 1 else "Serial Numbers",
                      " and ".join(hexs(x) for x in m.serials))
            field("Bound to", ", ".join(m.bound) if m.bound else "nothing (unbound)")

    section("OEM_PK_HASH (device / QFIL Loader PK hash = SHA of FULL root cert DER)")
    roots, seen = [], set()
    for r in all_roots:
        # the same root recurs per authority and per image of a multi-elf
        # container, so identity is the cert der itself, not the parsed dict
        if r['root'] and r['root']['der'] not in seen:
            seen.add(r['root']['der'])
            roots.append(r['root'])
    if not roots:
        print(c(RED, "  No root certificates found"))
        return
    for i, root in enumerate(roots):
        print(f"\n  Root #{i+1}: {c(BOLD, root['info'].get('subject'))}")
        print(f"  {'cert-DER SHA256':<26} {c(GREEN, hashlib.sha256(root['der']).hexdigest())}  {DIM}<- secboot_sha2_root{RESET}")
        print(f"  {'cert-DER SHA384':<26} {c(GREEN, hashlib.sha384(root['der']).hexdigest())}  {DIM}<- default sha384 root{RESET}")
        pk256, pk384 = _pubkey_hashes(root['der'])
        if pk256:
            print(f"  {DIM}SPKI SHA256 (pubkey only, NOT the fuse): {pk256}{RESET}")
        if pk384:
            print(f"  {DIM}SPKI SHA384 (pubkey only, NOT the fuse): {pk384}{RESET}")

# --- debug policy (apdp / dp.mbn) payload -------------------------------------
# DBGP struct in the load segment of a signed debug policy elf. field map from
# 80-NM248-6 Rev K 3.1.1 + sec_dbg_t (scm_sip_interface.h / SecDbg.h), dbg_policy_t
# for rev 1. layout picked by matching the struct's own size field.
DP_MAGIC = b'DBGP'

DP_FLAGS = {
    # revision 1 numbering comes from dbg_policy_t, which carries two ids the
    # user guide's revision 1 table leaves out (bits 2 and 3)
    1: {0: 'ENABLE_ONLINE_CRASH_DUMPS', 1: 'ENABLE_OFFLINE_CRASH_DUMPS',
        2: 'DISABLE_AUTHENTICATION', 3: 'ENABLE_JTAG', 4: 'ENABLE_LOGGING'},
    2: {0: 'ENABLE_ONLINE_CRASH_DUMPS', 1: 'ENABLE_OFFLINE_CRASH_DUMPS',
        2: 'ENABLE_JTAG', 3: 'ENABLE_LOGS'},
    3: {0: 'ENABLE_ONLINE_CRASH_DUMPS', 1: 'ENABLE_OFFLINE_CRASH_DUMPS',
        2: 'ENABLE_JTAG', 3: 'ENABLE_LOGS', 24: 'ENABLE_NONSECURE_CRASH_DUMPS',
        25: 'APPS_ENCRYPTED_MINI_DUMPS', 26: 'MPSS_ENCRYPTED_MINI_DUMPS',
        27: 'LPASS_ENCRYPTED_MINI_DUMPS', 28: 'CSS_ENCRYPTED_MINI_DUMPS',
        29: 'ADSP_ENCRYPTED_MINI_DUMPS', 30: 'CDSP_ENCRYPTED_MINI_DUMPS',
        31: 'WLAN_ENCRYPTED_MINI_DUMPS'},
    4: {0: 'ENABLE_ONLINE_CRASH_DUMPS', 1: 'ENABLE_OFFLINE_CRASH_DUMPS',
        2: 'ENABLE_JTAG', 3: 'ENABLE_LOGS', 24: 'ENABLE_NONSECURE_CRASH_DUMPS'},
    5: {0: 'ENABLE_ONLINE_CRASH_DUMPS', 1: 'ENABLE_OFFLINE_CRASH_DUMPS',
        2: 'ENABLE_JTAG', 3: 'ENABLE_LOGS', 4: 'ENABLE_MODEM_INV_DEBUG',
        5: 'ENABLE_MODEM_NINV_DEBUG', 6: 'ENABLE_DEBUG_INV',
        24: 'ENABLE_NONSECURE_CRASH_DUMPS', 25: 'APPS_ENCRYPTED_MINI_DUMPS',
        26: 'MPSS_ENCRYPTED_MINI_DUMPS', 27: 'LPASS_ENCRYPTED_MINI_DUMPS',
        28: 'CSS_ENCRYPTED_MINI_DUMPS', 29: 'ADSP_ENCRYPTED_MINI_DUMPS',
        30: 'CDSP_ENCRYPTED_MINI_DUMPS', 31: 'WLAN_ENCRYPTED_MINI_DUMPS'}}

# bit pairs that encode a value rather than a flag, per revision
DP_FIELDS = {5: [(7, 8, 'ENABLE_DEBUG_LEVEL',
                  {0: 'off', 1: 'NonSecure', 2: 'CP + NonSecure',
                   3: 'CP + QSEE + NonSecure'})]}

# first bit of the oem-reserved range, per revision
DP_OEM_BIT = {1: 48, 2: 48, 3: 48, 4: 48, 5: 40}

# images the image_id_bitmap selects, bit position -> name
DP_IMAGE_BITS = {0: 'XBL', 1: 'MBA', 2: 'AMSS_HASH_TABLE'}

def _dp_sizes(hash_sz, n_roots, qti, n_serial=200):
    """byte size of a revision >= 2 DBGP struct with the given shape"""
    return (4 + 4 + 4 + 8 + 4 + 4 + n_roots * hash_sz + 4 + n_serial * 4
            + (4 + n_roots * hash_sz if qti else 0))

def _dp_legacy_size(hash_sz=32, n_roots=8, n_images=32):
    """revision 1 dbg_policy_t: serial range instead of a serial list"""
    return 4 + 4 + 4 + 4 + 4 + 4 + 4 + 4 + 4 + n_images * 4 + 4 + n_roots * hash_sz

def is_debug_policy(data):
    if len(data) < 12 or data[:4] != DP_MAGIC:
        return False
    size, rev = struct.unpack_from('<II', data, 4)
    return 0 < size <= len(data) + 64 and 0 < rev <= 16

def _dp_shape(size, rev):
    """pick the struct shape whose total length matches the size field.
    returns ('modern', hash_sz, n_roots, has_qti) / ('legacy', 32, 8, False) / None"""
    cands = []
    for hsz in (48, 32):
        for nr in (4, 8):
            for qti in (True, False):
                cands.append((_dp_sizes(hsz, nr, qti), ('modern', hsz, nr, qti)))
    cands.append((_dp_legacy_size(), ('legacy', 32, 8, False)))
    exact = [shape for total, shape in cands if total == size]
    if exact:
        # prefer the shape this revision is documented to use
        want_q = rev >= 3
        want_h = 48 if rev >= 5 else 32
        exact.sort(key=lambda s: (s[0] != ('legacy' if rev <= 1 else 'modern'),
                                  s[1] != want_h, s[3] != want_q))
        return exact[0]
    return None

def print_debug_policy(data):
    section("Debug Policy (DBGP)")
    size, rev = struct.unpack_from('<II', data, 4)
    field("Magic", data[:4].decode('ascii', 'replace'))
    field("Size", f"{size} bytes")
    field("Revision", rev)
    shape = _dp_shape(size, rev)
    if shape is None:
        print(c(YELLOW, f"  no known DBGP layout is {size} bytes long; "
                        f"fields below are not decoded."))
        return
    kind, hash_sz, n_roots, has_qti = shape
    field("Layout matched", f"{kind}, {n_roots} root slots, "
                            f"{'SHA384' if hash_sz == 48 else 'SHA256'} hashes"
                            f"{', with QTI root list' if has_qti else ''}")
    # the size field is matched against known layouts with slack, so a truncated
    # policy is still recognised - decode it as far as the bytes actually go
    if size > len(data):
        print(c(RED, f"  Truncated: the size field says {size} bytes,"
                     f" only {len(data)} are present; decoding what is there."))

    # n le u32s at `off`, or None once the data runs out
    def u32(off, n=1):
        if off < 0 or off + 4 * n > len(data):
            return None
        return struct.unpack_from('<%dI' % n, data, off)

    if kind == 'legacy':
        head = u32(12, 6)
        if head is None:
            print(c(RED, "  Truncated before the legacy header fields."))
            return
        (s_start, s_end, _rsv, flags2, flags, img_cnt) = head
        o = 36
        images = list(u32(o, 32) or ()); o += 128
        rch = u32(o); o += 4
        rch_cnt = rch[0] if rch else 0
        field("Serial Number Range", f"{hexs(s_start)} .. {hexs(s_end)}")
        if flags2:
            field("Flags2", hexs(flags2))
        flags = flags & 0xFFFFFFFF
        img_bitmap = None
    else:
        head = u32(12, 4)
        if head is None:
            print(c(RED, "  Truncated before the flags and root-hash count."))
            return
        flags = head[0] | (head[1] << 32)
        img_bitmap, rch_cnt = head[2], head[3]
        o = 28
        images = None

    # --- flags ---------------------------------------------------------------
    names = DP_FLAGS.get(rev, DP_FLAGS[5])
    oem_bit = DP_OEM_BIT.get(rev, 48)
    pairs = {b for lo, hi, _n, _m in DP_FIELDS.get(rev, []) for b in (lo, hi)}
    field("Flags", hexs(flags))
    on = [(b, names.get(b)) for b in range(64)
          if (flags >> b) & 1 and b not in pairs]
    for b, nm in on:
        if b >= oem_bit:
            print(f"    bit{b:<2}  {c(CYAN, 'OEM reserved')}")
        elif nm:
            print(f"    bit{b:<2}  {c(GREEN, 'DP_' + nm)}")
        else:
            print(f"    bit{b:<2}  {c(YELLOW, 'set, not named for revision %d' % rev)}")
    for lo, hi, nm, meaning in DP_FIELDS.get(rev, []):
        v = ((flags >> lo) & 1) | (((flags >> hi) & 1) << 1)
        print(f"    bit{lo},{hi} {c(GREEN, 'DP_' + nm)} = {v} "
              f"({meaning.get(v, '?')})")
    if not on and not DP_FIELDS.get(rev):
        print(c(DIM, "    (no flags set)"))

    # --- image ids -----------------------------------------------------------
    if img_bitmap is not None:
        sel = [DP_IMAGE_BITS.get(b, f"bit{b}") for b in range(32) if (img_bitmap >> b) & 1]
        field("Image Bit Map", hexs(img_bitmap),
              ", ".join(sel) if sel else
              "empty - policy cert hash is root of trust for ALL images")
    elif images is not None:
        used = [hexs(i) for i in images[:img_cnt]] if img_cnt <= 32 else []
        field("Image ID Count", img_cnt)
        if used:
            field("Image IDs", ", ".join(used))

    # --- root cert hashes ----------------------------------------------------
    def _hashes(off, cnt, label):
        field(label + " Count", cnt)
        shown = 0
        for i in range(min(cnt, n_roots)):
            h = data[off + i * hash_sz: off + (i + 1) * hash_sz]
            if len(h) != hash_sz:
                break
            z = all(x == 0 for x in h)
            print(f"    [{i}] {'0x' + h.hex()}"
                  + (c(DIM, "   (empty slot)") if z else
                     c(GREEN, "   <- replaces OEM_PK_HASH as root of trust")))
            shown += 1
        return off + n_roots * hash_sz

    o = _hashes(o, rch_cnt, "OEM Root Cert Hash")

    if kind == 'modern':
        sc = u32(o); o += 4
        if sc is None:
            return
        ser_cnt = sc[0]
        field("Serial Number Count", ser_cnt)
        if ser_cnt:
            fits = max(0, len(data) - o) // 4
            for i, sn in enumerate(u32(o, min(ser_cnt, 200, fits)) or ()):
                print(f"    [{i}] {hexs(sn)}  ({sn})")
        o += 200 * 4
        if has_qti:
            qn = u32(o); o += 4
            if qn:
                _hashes(o, qn[0], "QTI Root Cert Hash")


def main():
    ap = argparse.ArgumentParser(description='Qualcomm MBN/ELF firmware image inspector')
    ap.add_argument('file', help='input .elf / .mbn / .melf')
    ap.add_argument('-v', '--verbose', action='count', default=0, help='-v x509 chain, -vv hex dumps')
    ap.add_argument('--security-profile', nargs='+', help='profile xml(s) to name tme debug options and fuses')
    args = ap.parse_args()
    global PROFILES
    profiles = PROFILES = load_security_profiles(args.security_profile)

    if not os.path.isfile(args.file):
        print(c(RED, f"Error: file not found: {args.file}")); sys.exit(1)
    with open(args.file, 'rb') as f:
        data = f.read()

    header(f"Qualcomm Firmware Inspector  -  {os.path.basename(args.file)}")
    print(f"  {DIM}Author : Littlenine (github.com/LittlenineEnnea){RESET}")
    print(f"  File: {args.file}")
    print(f"  Size: {len(data):,} bytes  (0x{len(data):x})")
    print(f"  MD5:  {hashlib.md5(data).hexdigest()}")
    print(f"  SHA256: {hashlib.sha256(data).hexdigest()}")

    # standalone sec.dat fuse image (not an elf)
    if is_sec_dat(data):
        fr, fsrc = _fuse_rows_for(None, profiles)
        print_sec_dat(data, fr, fsrc)
        print_summary(data, [])
        print()
        return

    # programmer.elf / *.melf style containers hold several complete signed elfs
    # end to end; parse each one instead of only the first (unsigned) stage
    images = split_elf_images(data)
    multi = len(images) > 1
    if multi:
        print_container_overview(data, images)

    all_roots = []
    for idx, (base, size) in enumerate(images):
        if multi:
            name = image_identity(data, base)[2]
            what = f"{name}  -  " if name else ""
            header(f"Image {idx + 1} of {len(images)}  -  {what}"
                   f"offset {hexs(base)}, {size:,} bytes")
        roots = inspect_image(data[base:base + size], args.verbose, profiles)
        if roots is None:
            if not multi:
                sys.exit(1)
            continue
        all_roots += roots

    print_summary(data, all_roots)
    print()

def inspect_image(data, verbose, profiles):
    """parse one complete elf image: headers, extra segments, hash table segment."""
    elf, segments = parse_elf(data, verbose)
    if elf is None:
        return None
    # parse_elf may have found the elf past a container header; segment offsets
    # are relative to it, so read them from there too
    data = data[elf['base']:]

    # a sec-elf fuse file names its fuses per soc; get the soc from the hash segment
    hp = elf['hash_phdr']
    img_soc = _hashseg_soc(data[hp['offset']:hp['offset'] + hp['filesz']]) if hp else None
    fuse_rows, fuse_src = _fuse_rows_for(img_soc, profiles)

    # extra segments (apdp/debug policy tme, multi-image, sec-elf fuse) sit in a
    # load segment before the hash segment
    for s in segments:
        if s['os_type'] in (OS_SEG_HASH, OS_SEG_PHDR) or not s['filesz']:
            continue
        sd = data[s['offset']:s['offset'] + s['filesz']]
        if is_debug_policy(sd):
            print_debug_policy(sd); break
        if is_tme_segment(sd):
            print_tme_segment(sd, profiles); break
        if is_multi_image_segment(sd):
            print_multi_image_segment(sd); break
        if is_sec_dat(sd):
            print_sec_dat(sd, fuse_rows, fuse_src); break

    all_roots = []
    if not hp:
        section("Signing Info")
        print(c(YELLOW, "  No Hash Table Segment (unsigned image, or a non-MBN / TME container)."))
    else:
        seg = data[hp['offset']:hp['offset'] + hp['filesz']]
        if len(seg) < 8:
            section("Signing Info")
            print(c(RED, f"  Hash Table Segment is {len(seg)} bytes, too short to read"
                         f" its version from."))
            return []
        ver = struct.unpack_from('<I', seg, 4)[0]
        parsers = {3: parse_v3, 5: parse_v5, 6: parse_v6, 7: parse_v7, 8: parse_v8}
        try:
            if ver in parsers:
                all_roots = parsers[ver](seg, ImageCtx(data, segments))
            else:
                section("Hash Table Segment Header")
                field("Version", ver)
                print(c(YELLOW, f"  hash table segment version {ver} not structured here."))
        except Exception as e:
            print(c(RED, f"  hash table segment parse error: {e}"))

    if all_roots:
        print_cert_chains(all_roots, verbose)
    return all_roots

if __name__ == '__main__':
    main()
