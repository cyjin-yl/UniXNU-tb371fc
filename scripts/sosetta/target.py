"""Target CPU descriptions for Sosetta.

A target is the set of AArch64 EL0 instructions *every* core of one SoC
implements. Heterogeneous cores are intersected, because a thread can migrate.
The description separates what was observed on the device from what vendor
documents state; neither is upgraded by a successful translation.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "configs/sosetta-targets.json"
SCHEMA = "sosetta-targets-v1"

# Linux arch/arm64/include/uapi/asm/hwcap.h, AT_HWCAP bits 0-31, mapped to the
# Arm feature that grants instructions. EVTSTRM (2) and CPUID (11) are kernel
# services rather than instruction-set features and are intentionally absent.
HWCAP_FEATURES = {
    0: "FEAT_FP", 1: "FEAT_AdvSIMD", 3: "FEAT_AES", 4: "FEAT_PMULL", 5: "FEAT_SHA1",
    6: "FEAT_SHA256", 7: "FEAT_CRC32", 8: "FEAT_LSE", 9: "FEAT_FP16", 10: "FEAT_FP16",
    12: "FEAT_RDM", 13: "FEAT_JSCVT", 14: "FEAT_FCMA", 15: "FEAT_LRCPC", 16: "FEAT_DPB",
    17: "FEAT_SHA3", 18: "FEAT_SM3", 19: "FEAT_SM4", 20: "FEAT_DotProd", 21: "FEAT_SHA512",
    22: "FEAT_SVE", 23: "FEAT_FHM", 24: "FEAT_DIT", 25: "FEAT_LSE2", 26: "FEAT_LRCPC2",
    27: "FEAT_FlagM", 28: "FEAT_SSBS", 29: "FEAT_SB", 30: "FEAT_PAuth", 31: "FEAT_PAuth",
}
_SERVICE_BITS = (1 << 2) | (1 << 11)

# ID register fields that grant EL0 instructions: (register, field, minimum) -> feature.
ID_FIELD_FEATURES = {
    ("ID_AA64ISAR0_EL1", "AES", 1): "FEAT_AES", ("ID_AA64ISAR0_EL1", "AES", 2): "FEAT_PMULL",
    ("ID_AA64ISAR0_EL1", "SHA1", 1): "FEAT_SHA1", ("ID_AA64ISAR0_EL1", "SHA2", 1): "FEAT_SHA256",
    ("ID_AA64ISAR0_EL1", "SHA2", 2): "FEAT_SHA512", ("ID_AA64ISAR0_EL1", "CRC32", 1): "FEAT_CRC32",
    ("ID_AA64ISAR0_EL1", "Atomic", 2): "FEAT_LSE", ("ID_AA64ISAR0_EL1", "RDM", 1): "FEAT_RDM",
    ("ID_AA64ISAR0_EL1", "SHA3", 1): "FEAT_SHA3", ("ID_AA64ISAR0_EL1", "SM3", 1): "FEAT_SM3",
    ("ID_AA64ISAR0_EL1", "SM4", 1): "FEAT_SM4", ("ID_AA64ISAR0_EL1", "DP", 1): "FEAT_DotProd",
    ("ID_AA64ISAR0_EL1", "TS", 1): "FEAT_FlagM", ("ID_AA64ISAR0_EL1", "TS", 2): "FEAT_FlagM2",
    ("ID_AA64ISAR1_EL1", "DPB", 1): "FEAT_DPB", ("ID_AA64ISAR1_EL1", "DPB", 2): "FEAT_DPB2",
    ("ID_AA64ISAR1_EL1", "APA", 1): "FEAT_PAuth", ("ID_AA64ISAR1_EL1", "API", 1): "FEAT_PAuth",
    ("ID_AA64ISAR1_EL1", "GPA", 1): "FEAT_PAuth", ("ID_AA64ISAR1_EL1", "GPI", 1): "FEAT_PAuth",
    ("ID_AA64ISAR1_EL1", "JSCVT", 1): "FEAT_JSCVT", ("ID_AA64ISAR1_EL1", "FCMA", 1): "FEAT_FCMA",
    ("ID_AA64ISAR1_EL1", "LRCPC", 1): "FEAT_LRCPC", ("ID_AA64ISAR1_EL1", "LRCPC", 2): "FEAT_LRCPC2",
    ("ID_AA64ISAR1_EL1", "SB", 1): "FEAT_SB", ("ID_AA64ISAR1_EL1", "FRINTTS", 1): "FEAT_FRINTTS",
    # FP/AdvSIMD use 0 for "implemented" and 1 for "with half precision".
    ("ID_AA64PFR0_EL1", "FP", 0): "FEAT_FP", ("ID_AA64PFR0_EL1", "FP", 1): "FEAT_FP16",
    ("ID_AA64PFR0_EL1", "AdvSIMD", 0): "FEAT_AdvSIMD",
    ("ID_AA64PFR0_EL1", "DIT", 1): "FEAT_DIT", ("ID_AA64PFR0_EL1", "SVE", 1): "FEAT_SVE",
    # SSBS == 1 provides PSTATE.SSBS without the MSR/MRS forms; only 2 grants instructions.
    ("ID_AA64PFR1_EL1", "SSBS", 2): "FEAT_SSBS", ("ID_AA64PFR1_EL1", "MTE", 1): "FEAT_MTE",
    ("ID_AA64MMFR2_EL1", "AT", 1): "FEAT_LSE2",
}


class TargetError(ValueError):
    pass


def hwcap_features(value: int) -> frozenset[str]:
    """Instruction-set features asserted by an AT_HWCAP value."""
    if type(value) is not int or not 0 <= value < (1 << 32):
        raise TargetError("AT_HWCAP must be an unsigned 32-bit value")
    return frozenset(HWCAP_FEATURES[bit] for bit in range(32)
                     if value >> bit & 1 and not _SERVICE_BITS >> bit & 1)


def described_features(core: dict) -> frozenset[str]:
    """Features one documented core grants, from its listed ID register fields."""
    found = set()
    for (register, name, minimum), feature in ID_FIELD_FEATURES.items():
        fields = core.get(register)
        if not isinstance(fields, dict) or name not in fields:
            raise TargetError(f"documented core lacks {register}.{name}")
        if type(fields[name]) is not int or not 0 <= fields[name] <= 15:
            raise TargetError(f"invalid {register}.{name}")
        if fields[name] >= minimum and fields[name] != 15:
            found.add(feature)
    return frozenset(found)


@dataclass(frozen=True)
class Target:
    name: str
    features: frozenset[str]
    llvm_mattr: str
    record: dict
    digest: str

    def has(self, feature: str) -> bool:
        return feature in self.features

    def summary(self) -> dict:
        return dict(name=self.name, sha256=self.digest, architecture=self.record["architecture"],
                    features=sorted(self.features), llvm_mattr=self.llvm_mattr,
                    observed_grade=self.record["observed"]["grade"],
                    described_grade=self.record["described"]["grade"],
                    physical_execution_verified=False)


def _validate(name: str, record: dict) -> Target:
    features = record.get("features")
    if not isinstance(features, list) or sorted(set(features)) != features:
        raise TargetError(f"{name}: features must be a sorted, unique list")
    declared = frozenset(features)
    observed = record["observed"]
    seen = hwcap_features(int(observed["at_hwcap"], 16))
    if int(observed["at_hwcap2"], 16):
        raise TargetError(f"{name}: AT_HWCAP2 features are not modelled")
    if seen != declared:
        raise TargetError(f"{name}: declared features differ from the observed AT_HWCAP: "
                          f"{sorted(seen ^ declared)}")
    cores = record["described"]["cores"]
    if not isinstance(cores, dict) or not cores:
        raise TargetError(f"{name}: no documented cores")
    common = None
    for core in cores.values():
        granted = described_features(core)
        common = granted if common is None else common & granted
    if common != declared:
        raise TargetError(f"{name}: declared features differ from the documented core intersection: "
                          f"{sorted(common ^ declared)}")
    mattr = record.get("llvm_mattr")
    if not isinstance(mattr, str) or not all(part.startswith("+") and part[1:] for part in mattr.split(",")):
        raise TargetError(f"{name}: llvm_mattr must only enable features")
    digest = hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return Target(name, declared, mattr, record, digest)


def catalog(path: Path = CONFIG) -> dict[str, Target]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("schema") != SCHEMA or not isinstance(data.get("targets"), dict):
        raise TargetError("unsupported Sosetta target catalog")
    return {name: _validate(name, record) for name, record in data["targets"].items()}


def load(name: str, path: Path = CONFIG) -> Target:
    targets = catalog(path)
    if name not in targets:
        raise TargetError(f"unknown Sosetta target {name!r}; known: {', '.join(sorted(targets))}")
    return targets[name]
