"""Authenticode 签名验证。

预检需要的只有一件事：这个 DLL 在「仅允许微软签名镜像」的目标里能不能被加载。
所以我们只判断「是否通过可信验证」，不尝试提取签名者名称（阶段 2 再补）。
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass

from .winapi import GUID, WINTRUST_DATA, WINTRUST_FILE_INFO, api
from .winapi._errors import normalize

WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_CHOICE_FILE = 1
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000  # 不联网，避免验证被网络拖住

#: WINTRUST_ACTION_GENERIC_VERIFY_V2
ACTION_GENERIC_VERIFY_V2 = GUID(
    Data1=0x00AAC56B,
    Data2=0xCD44,
    Data3=0x11D0,
    Data4=(ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
)

TRUST_E_NOSIGNATURE = 0x800B0100
TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003
TRUST_E_PROVIDER_UNKNOWN = 0x800B0001
TRUST_E_BAD_DIGEST = 0x80096010
CERT_E_UNTRUSTEDROOT = 0x800B0109
CERT_E_CHAINING = 0x800B010A
CERT_E_EXPIRED = 0x800B0101

#: 视为「没有签名」的状态
NO_SIGNATURE_CODES = (TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN)

STATES = {
    "valid": "签名可信",
    "unsigned": "没有签名",
    "modified": "签名与文件内容不符（文件被改过）",
    "untrusted": "签名存在但不受信任",
    "unknown": "无法判断",
    "unavailable": "本机不支持签名验证",
}


@dataclass(frozen=True)
class SignatureReport:
    state: str
    code: int = 0

    @property
    def trusted(self) -> bool:
        return self.state == "valid"

    @property
    def has_signature(self) -> bool:
        return self.state in ("valid", "untrusted")

    @property
    def message(self) -> str:
        return STATES.get(self.state, self.state)

    def to_dict(self) -> dict[str, object]:
        return {"state": self.state, "code": self.code, "trusted": self.trusted, "message": self.message}


def verify(path: str) -> SignatureReport:
    """验证一个文件的签名。失败只返回状态，不抛异常。"""
    file_info = WINTRUST_FILE_INFO(
        cbStruct=ctypes.sizeof(WINTRUST_FILE_INFO),
        pcwszFilePath=path,
        hFile=None,
        pgKnownSubject=None,
    )
    data = WINTRUST_DATA(
        cbStruct=ctypes.sizeof(WINTRUST_DATA),
        pPolicyCallbackData=None,
        pSIPClientData=None,
        dwUIChoice=WTD_UI_NONE,
        fdwRevocationChecks=WTD_REVOKE_NONE,
        dwUnionChoice=WTD_CHOICE_FILE,
        pFile=ctypes.pointer(file_info),
        dwStateAction=WTD_STATEACTION_VERIFY,
        hWVTStateData=None,
        pwszURLReference=None,
        dwProvFlags=WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext=0,
        pSignatureSettings=None,
    )
    action = ACTION_GENERIC_VERIFY_V2
    try:
        result = api.WinVerifyTrust.call(None, ctypes.byref(action), ctypes.byref(data), kind="ntstatus")
    finally:
        # 无论结果如何都要关闭状态，否则 hWVTStateData 泄漏
        data.dwStateAction = WTD_STATEACTION_CLOSE
        api.WinVerifyTrust.call(None, ctypes.byref(action), ctypes.byref(data), kind="ntstatus")

    if result.value is None:
        return SignatureReport("unavailable", 0)
    code = normalize(result.value)
    if code == 0:
        return SignatureReport("valid", 0)
    if code in NO_SIGNATURE_CODES:
        return SignatureReport("unsigned", code)
    if code == TRUST_E_BAD_DIGEST:
        return SignatureReport("modified", code)
    if code in (CERT_E_UNTRUSTEDROOT, CERT_E_CHAINING, CERT_E_EXPIRED):
        return SignatureReport("untrusted", code)
    return SignatureReport("unknown", code)
