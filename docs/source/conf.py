"""Sphinx configuration for cybersecuritykit."""

import os
import re
import sys
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _dist_version
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(1, str(Path(__file__).resolve().parents[1]))

import gallery_cache  # noqa: E402  (docs/gallery_cache.py)


def _release():
    """Installed distribution version, falling back to cybersecuritykit/__init__.py.

    The metadata lookup only succeeds when cybersecuritykit is installed, so a
    docs build from a fresh clone would otherwise die with PackageNotFoundError.
    """
    try:
        return _dist_version("cybersecuritykit")
    except PackageNotFoundError:
        init = Path(__file__).resolve().parents[2] / "cybersecuritykit" / "__init__.py"
        return re.search(r'^__version__\s*=\s*"([^"]+)"', init.read_text(), re.M).group(1)


project = "cybersecuritykit"
author = "Charles Poli"
copyright = "2026, Charles Poli"
release = _release()
del _release

extensions = [
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",  # NumPy-style docstrings
    "sphinx.ext.mathjax",
    "sphinx.ext.doctest",
    "sphinx.ext.viewcode",
    "sphinx.ext.intersphinx",
    "myst_parser",
    "sphinx_gallery.gen_gallery",
    "sphinx_design",
    "jupyterlite_sphinx",
    "sphinx_sitemap",
    "sphinxext.opengraph",
]

exclude_patterns = ["_build", "Thumbs.db", ".DS_Store", "api/gallery/**/*.ipynb"]

napoleon_google_docstring = False
napoleon_numpy_docstring = True
napoleon_use_ivar = True
napoleon_preprocess_types = True
napoleon_type_aliases = {
    "iterable": "collections.abc.Iterable",
    "sequence": "collections.abc.Sequence",
    "mapping": "collections.abc.Mapping",
    "callable": "collections.abc.Callable",
    "collection": "collections.abc.Collection",
    "Mapping": "collections.abc.Mapping",
    "hashable": "collections.abc.Hashable",
    # Subpackage classes, in SUBPACKAGES order. Four short names exist in two
    # subpackages; the alias goes to the first owner listed and the other's
    # docstrings spell out the full path: Assertion (access; auth), RSAKeyPair
    # (auth; protocols), ReflectionResult (network; protocols), ScanResult
    # (malware; network).
    # classical
    "ADFGVXBreakResult": "cybersecuritykit.classical.core.base.ADFGVXBreakResult",
    "BombeResult": "cybersecuritykit.classical.core.base.BombeResult",
    "CoincidenceProfile": "cybersecuritykit.classical.core.base.CoincidenceProfile",
    "CribDragHit": "cybersecuritykit.classical.core.base.CribDragHit",
    "CribMenu": "cybersecuritykit.classical.core.base.CribMenu",
    "EnigmaSettings": "cybersecuritykit.classical.core.base.EnigmaSettings",
    "HillBreakResult": "cybersecuritykit.classical.core.base.HillBreakResult",
    "HillClimbResult": "cybersecuritykit.classical.core.base.HillClimbResult",
    "HomophonicResult": "cybersecuritykit.classical.core.base.HomophonicResult",
    "KasiskiResult": "cybersecuritykit.classical.core.base.KasiskiResult",
    "LorenzWheels": "cybersecuritykit.classical.core.base.LorenzWheels",
    "PeriodTest": "cybersecuritykit.classical.core.base.PeriodTest",
    "PlayfairBreakResult": "cybersecuritykit.classical.core.base.PlayfairBreakResult",
    "RejewskiCharacteristic": "cybersecuritykit.classical.core.base.RejewskiCharacteristic",
    "SecrecyResult": "cybersecuritykit.classical.core.base.SecrecyResult",
    "ShiftBreakResult": "cybersecuritykit.classical.core.base.ShiftBreakResult",
    "SpuriousKeyCount": "cybersecuritykit.classical.core.base.SpuriousKeyCount",
    "UnicityResult": "cybersecuritykit.classical.core.base.UnicityResult",
    "VigenereBreakResult": "cybersecuritykit.classical.core.base.VigenereBreakResult",
    # symmetric
    "AvalancheResult": "cybersecuritykit.symmetric.core.base.AvalancheResult",
    "BlockCipher": "cybersecuritykit.symmetric.core.base.BlockCipher",
    "CBCMACForgery": "cybersecuritykit.symmetric.core.base.CBCMACForgery",
    "FMSResult": "cybersecuritykit.symmetric.core.base.FMSResult",
    "GCMCiphertext": "cybersecuritykit.symmetric.core.base.GCMCiphertext",
    "GCMForgery": "cybersecuritykit.symmetric.core.base.GCMForgery",
    "HellmanResult": "cybersecuritykit.symmetric.core.base.HellmanResult",
    "HellmanTables": "cybersecuritykit.symmetric.core.base.HellmanTables",
    "KeyRecoveryResult": "cybersecuritykit.symmetric.core.base.KeyRecoveryResult",
    "LinearComplexityResult": "cybersecuritykit.symmetric.core.base.LinearComplexityResult",
    "LubyRackoffResult": "cybersecuritykit.symmetric.core.base.LubyRackoffResult",
    "MeetInTheMiddleResult": "cybersecuritykit.symmetric.core.base.MeetInTheMiddleResult",
    "PaddingOracleResult": "cybersecuritykit.symmetric.core.base.PaddingOracleResult",
    "SlideAttackResult": "cybersecuritykit.symmetric.core.base.SlideAttackResult",
    "SquareAttackResult": "cybersecuritykit.symmetric.core.base.SquareAttackResult",
    "Sweet32Result": "cybersecuritykit.symmetric.core.base.Sweet32Result",
    "WEPPacket": "cybersecuritykit.symmetric.core.base.WEPPacket",
    # pqc
    "AjtaiKey": "cybersecuritykit.pqc.core.base.AjtaiKey",
    "GoppaCode": "cybersecuritykit.pqc.core.base.GoppaCode",
    "GroverResult": "cybersecuritykit.pqc.core.base.GroverResult",
    "HORSTForgery": "cybersecuritykit.pqc.core.base.HORSTForgery",
    "HORSTKey": "cybersecuritykit.pqc.core.base.HORSTKey",
    "HORSTPublicKey": "cybersecuritykit.pqc.core.base.HORSTPublicKey",
    "HORSTSignature": "cybersecuritykit.pqc.core.base.HORSTSignature",
    "ISDResult": "cybersecuritykit.pqc.core.base.ISDResult",
    "KyberCiphertext": "cybersecuritykit.pqc.core.base.KyberCiphertext",
    "KyberEncapsulation": "cybersecuritykit.pqc.core.base.KyberEncapsulation",
    "KyberFailureRate": "cybersecuritykit.pqc.core.base.KyberFailureRate",
    "KyberKeyPair": "cybersecuritykit.pqc.core.base.KyberKeyPair",
    "KyberPublicKey": "cybersecuritykit.pqc.core.base.KyberPublicKey",
    "LLLResult": "cybersecuritykit.pqc.core.base.LLLResult",
    "LWEAttackResult": "cybersecuritykit.pqc.core.base.LWEAttackResult",
    "LWECiphertext": "cybersecuritykit.pqc.core.base.LWECiphertext",
    "LWEKeyPair": "cybersecuritykit.pqc.core.base.LWEKeyPair",
    "LWELatticeAttackResult": "cybersecuritykit.pqc.core.base.LWELatticeAttackResult",
    "LWEPublicKey": "cybersecuritykit.pqc.core.base.LWEPublicKey",
    "LinearizationResult": "cybersecuritykit.pqc.core.base.LinearizationResult",
    "LyubashevskyKeyPair": "cybersecuritykit.pqc.core.base.LyubashevskyKeyPair",
    "LyubashevskyPublicKey": "cybersecuritykit.pqc.core.base.LyubashevskyPublicKey",
    "LyubashevskySignature": "cybersecuritykit.pqc.core.base.LyubashevskySignature",
    "MatsumotoImaiKeyPair": "cybersecuritykit.pqc.core.base.MatsumotoImaiKeyPair",
    "MatsumotoImaiPrivateKey": "cybersecuritykit.pqc.core.base.MatsumotoImaiPrivateKey",
    "McElieceBreakResult": "cybersecuritykit.pqc.core.base.McElieceBreakResult",
    "McElieceKeyPair": "cybersecuritykit.pqc.core.base.McElieceKeyPair",
    "McEliecePrivateKey": "cybersecuritykit.pqc.core.base.McEliecePrivateKey",
    "McEliecePublicKey": "cybersecuritykit.pqc.core.base.McEliecePublicKey",
    "NTRUAttackResult": "cybersecuritykit.pqc.core.base.NTRUAttackResult",
    "NTRUKeyPair": "cybersecuritykit.pqc.core.base.NTRUKeyPair",
    "NTRUPublicKey": "cybersecuritykit.pqc.core.base.NTRUPublicKey",
    "NiederreiterKeyPair": "cybersecuritykit.pqc.core.base.NiederreiterKeyPair",
    "NiederreiterPrivateKey": "cybersecuritykit.pqc.core.base.NiederreiterPrivateKey",
    "NiederreiterPublicKey": "cybersecuritykit.pqc.core.base.NiederreiterPublicKey",
    "OilVinegarKeyPair": "cybersecuritykit.pqc.core.base.OilVinegarKeyPair",
    "OilVinegarPrivateKey": "cybersecuritykit.pqc.core.base.OilVinegarPrivateKey",
    "QuadraticMap": "cybersecuritykit.pqc.core.base.QuadraticMap",
    "RainbowBreakResult": "cybersecuritykit.pqc.core.base.RainbowBreakResult",
    "RingLWECiphertext": "cybersecuritykit.pqc.core.base.RingLWECiphertext",
    "RingLWEKeyPair": "cybersecuritykit.pqc.core.base.RingLWEKeyPair",
    "RingLWEPublicKey": "cybersecuritykit.pqc.core.base.RingLWEPublicKey",
    "SISCollision": "cybersecuritykit.pqc.core.base.SISCollision",
    "SPHINCSKey": "cybersecuritykit.pqc.core.base.SPHINCSKey",
    "SPHINCSPublicKey": "cybersecuritykit.pqc.core.base.SPHINCSPublicKey",
    "SPHINCSSignature": "cybersecuritykit.pqc.core.base.SPHINCSSignature",
    "ShorResult": "cybersecuritykit.pqc.core.base.ShorResult",
    "SignatureLeakage": "cybersecuritykit.pqc.core.base.SignatureLeakage",
    "WinternitzCost": "cybersecuritykit.pqc.core.base.WinternitzCost",
    "WinternitzForgery": "cybersecuritykit.pqc.core.base.WinternitzForgery",
    "WinternitzKey": "cybersecuritykit.pqc.core.base.WinternitzKey",
    "WinternitzPublicKey": "cybersecuritykit.pqc.core.base.WinternitzPublicKey",
    "WinternitzSignature": "cybersecuritykit.pqc.core.base.WinternitzSignature",
    "XMSSForgery": "cybersecuritykit.pqc.core.base.XMSSForgery",
    "XMSSKey": "cybersecuritykit.pqc.core.base.XMSSKey",
    "XMSSPublicKey": "cybersecuritykit.pqc.core.base.XMSSPublicKey",
    "XMSSSignature": "cybersecuritykit.pqc.core.base.XMSSSignature",
    "XMSSSigned": "cybersecuritykit.pqc.core.base.XMSSSigned",
    # protocols
    "APRequest": "cybersecuritykit.protocols.core.base.APRequest",
    "BANFormula": "cybersecuritykit.protocols.core.base.BANFormula",
    "BANResult": "cybersecuritykit.protocols.core.base.BANResult",
    "BleichenbacherResult": "cybersecuritykit.protocols.core.base.BleichenbacherResult",
    "DHGroup": "cybersecuritykit.protocols.core.base.DHGroup",
    "DHKeyPair": "cybersecuritykit.protocols.core.base.DHKeyPair",
    "DictionaryAttackResult": "cybersecuritykit.protocols.core.base.DictionaryAttackResult",
    "DiscreteLogResult": "cybersecuritykit.protocols.core.base.DiscreteLogResult",
    "DolevYaoResult": "cybersecuritykit.protocols.core.base.DolevYaoResult",
    "EKEResult": "cybersecuritykit.protocols.core.base.EKEResult",
    "KRACKResult": "cybersecuritykit.protocols.core.base.KRACKResult",
    "KerberosLogin": "cybersecuritykit.protocols.core.base.KerberosLogin",
    "KerberosRealm": "cybersecuritykit.protocols.core.base.KerberosRealm",
    "KerberosTicket": "cybersecuritykit.protocols.core.base.KerberosTicket",
    "KerberosVerdict": "cybersecuritykit.protocols.core.base.KerberosVerdict",
    "LogjamResult": "cybersecuritykit.protocols.core.base.LogjamResult",
    "LoweAttackResult": "cybersecuritykit.protocols.core.base.LoweAttackResult",
    "MITMResult": "cybersecuritykit.protocols.core.base.MITMResult",
    "ModelCheckResult": "cybersecuritykit.protocols.core.base.ModelCheckResult",
    "NSRun": "cybersecuritykit.protocols.core.base.NSRun",
    "NegotiationResult": "cybersecuritykit.protocols.core.base.NegotiationResult",
    "ProtocolMessage": "cybersecuritykit.protocols.core.base.ProtocolMessage",
    "RSAPrivateKey": "cybersecuritykit.protocols.core.base.RSAPrivateKey",
    "RSAPublicKey": "cybersecuritykit.protocols.core.base.RSAPublicKey",
    "RatchetCompromise": "cybersecuritykit.protocols.core.base.RatchetCompromise",
    "RatchetMessage": "cybersecuritykit.protocols.core.base.RatchetMessage",
    "RatchetSession": "cybersecuritykit.protocols.core.base.RatchetSession",
    "RenegotiationResult": "cybersecuritykit.protocols.core.base.RenegotiationResult",
    "ReplayResult": "cybersecuritykit.protocols.core.base.ReplayResult",
    "SigmaResult": "cybersecuritykit.protocols.core.base.SigmaResult",
    "TLS13Result": "cybersecuritykit.protocols.core.base.TLS13Result",
    "Term": "cybersecuritykit.protocols.core.base.Term",
    "X3DHResult": "cybersecuritykit.protocols.core.base.X3DHResult",
    # auth
    "Authenticator": "cybersecuritykit.auth.core.base.Authenticator",
    "BiometricScores": "cybersecuritykit.auth.core.base.BiometricScores",
    "CHAPExchange": "cybersecuritykit.auth.core.base.CHAPExchange",
    "CrackResult": "cybersecuritykit.auth.core.base.CrackResult",
    "DriftResult": "cybersecuritykit.auth.core.base.DriftResult",
    "EqualErrorRate": "cybersecuritykit.auth.core.base.EqualErrorRate",
    "ErrorRates": "cybersecuritykit.auth.core.base.ErrorRates",
    "GuessingMetrics": "cybersecuritykit.auth.core.base.GuessingMetrics",
    "HoneywordAttack": "cybersecuritykit.auth.core.base.HoneywordAttack",
    "LamportServer": "cybersecuritykit.auth.core.base.LamportServer",
    "LamportVerification": "cybersecuritykit.auth.core.base.LamportVerification",
    "MemoryHardHash": "cybersecuritykit.auth.core.base.MemoryHardHash",
    "PCFGGuesses": "cybersecuritykit.auth.core.base.PCFGGuesses",
    "PCFGModel": "cybersecuritykit.auth.core.base.PCFGModel",
    "PasswordFile": "cybersecuritykit.auth.core.base.PasswordFile",
    "PasswordRecord": "cybersecuritykit.auth.core.base.PasswordRecord",
    "PhishingOutcome": "cybersecuritykit.auth.core.base.PhishingOutcome",
    "RSAKeyPair": "cybersecuritykit.auth.core.base.RSAKeyPair",
    "RainbowLookup": "cybersecuritykit.auth.core.base.RainbowLookup",
    "RainbowTable": "cybersecuritykit.auth.core.base.RainbowTable",
    "SlowHash": "cybersecuritykit.auth.core.base.SlowHash",
    "SweetwordSet": "cybersecuritykit.auth.core.base.SweetwordSet",
    "TradeoffCost": "cybersecuritykit.auth.core.base.TradeoffCost",
    "WebAuthnCredential": "cybersecuritykit.auth.core.base.WebAuthnCredential",
    "ZipfFit": "cybersecuritykit.auth.core.base.ZipfFit",
    # access
    "ABACCondition": "cybersecuritykit.access.core.base.ABACCondition",
    "ABACDecision": "cybersecuritykit.access.core.base.ABACDecision",
    "ABACPolicy": "cybersecuritykit.access.core.base.ABACPolicy",
    "ABACRule": "cybersecuritykit.access.core.base.ABACRule",
    "AccessMatrix": "cybersecuritykit.access.core.base.AccessMatrix",
    "AccessRequest": "cybersecuritykit.access.core.base.AccessRequest",
    "Assertion": "cybersecuritykit.access.core.base.Assertion",
    "Capability": "cybersecuritykit.access.core.base.Capability",
    "ChineseWallResult": "cybersecuritykit.access.core.base.ChineseWallResult",
    "ClarkWilsonDecision": "cybersecuritykit.access.core.base.ClarkWilsonDecision",
    "ClarkWilsonPolicy": "cybersecuritykit.access.core.base.ClarkWilsonPolicy",
    "ClarkWilsonRun": "cybersecuritykit.access.core.base.ClarkWilsonRun",
    "ComplianceResult": "cybersecuritykit.access.core.base.ComplianceResult",
    "DeputyResult": "cybersecuritykit.access.core.base.DeputyResult",
    "HRUCommand": "cybersecuritykit.access.core.base.HRUCommand",
    "HRUStep": "cybersecuritykit.access.core.base.HRUStep",
    "HRUSystem": "cybersecuritykit.access.core.base.HRUSystem",
    "MediationResult": "cybersecuritykit.access.core.base.MediationResult",
    "NoninterferenceResult": "cybersecuritykit.access.core.base.NoninterferenceResult",
    "PrivilegeAudit": "cybersecuritykit.access.core.base.PrivilegeAudit",
    "RBACPolicy": "cybersecuritykit.access.core.base.RBACPolicy",
    "RBACSize": "cybersecuritykit.access.core.base.RBACSize",
    "RelationTuple": "cybersecuritykit.access.core.base.RelationTuple",
    "SafetyResult": "cybersecuritykit.access.core.base.SafetyResult",
    "SecurityLevel": "cybersecuritykit.access.core.base.SecurityLevel",
    "StateMachine": "cybersecuritykit.access.core.base.StateMachine",
    "TCSECRating": "cybersecuritykit.access.core.base.TCSECRating",
    "TakeGrantGraph": "cybersecuritykit.access.core.base.TakeGrantGraph",
    "TakeGrantResult": "cybersecuritykit.access.core.base.TakeGrantResult",
    "TakeGrantStep": "cybersecuritykit.access.core.base.TakeGrantStep",
    "ZanzibarCheck": "cybersecuritykit.access.core.base.ZanzibarCheck",
    # software
    "ASLRResult": "cybersecuritykit.software.core.base.ASLRResult",
    "ConcolicResult": "cybersecuritykit.software.core.base.ConcolicResult",
    "FuzzResult": "cybersecuritykit.software.core.base.FuzzResult",
    "Gadget": "cybersecuritykit.software.core.base.Gadget",
    "HeartbleedResult": "cybersecuritykit.software.core.base.HeartbleedResult",
    "Instruction": "cybersecuritykit.software.core.base.Instruction",
    "Layout": "cybersecuritykit.software.core.base.Layout",
    "Mitigations": "cybersecuritykit.software.core.base.Mitigations",
    "Program": "cybersecuritykit.software.core.base.Program",
    "QueryResult": "cybersecuritykit.software.core.base.QueryResult",
    "Region": "cybersecuritykit.software.core.base.Region",
    "SmashResult": "cybersecuritykit.software.core.base.SmashResult",
    "SymbolicPath": "cybersecuritykit.software.core.base.SymbolicPath",
    "VMResult": "cybersecuritykit.software.core.base.VMResult",
    "XSSResult": "cybersecuritykit.software.core.base.XSSResult",
    # sidechannel
    "ExponentRecoveryResult": "cybersecuritykit.sidechannel.core.base.ExponentRecoveryResult",
    "FactorRecoveryResult": "cybersecuritykit.sidechannel.core.base.FactorRecoveryResult",
    # malware
    "Automaton": "cybersecuritykit.malware.core.base.Automaton",
    "BandwidthResult": "cybersecuritykit.malware.core.base.BandwidthResult",
    "CohenResult": "cybersecuritykit.malware.core.base.CohenResult",
    "ContactGraph": "cybersecuritykit.malware.core.base.ContactGraph",
    "EmailWormResult": "cybersecuritykit.malware.core.base.EmailWormResult",
    "EpidemicCurve": "cybersecuritykit.malware.core.base.EpidemicCurve",
    "KillSwitchResult": "cybersecuritykit.malware.core.base.KillSwitchResult",
    "Lineage": "cybersecuritykit.malware.core.base.Lineage",
    "LogisticFit": "cybersecuritykit.malware.core.base.LogisticFit",
    "MiraiResult": "cybersecuritykit.malware.core.base.MiraiResult",
    "MorrisResult": "cybersecuritykit.malware.core.base.MorrisResult",
    "QuarantineResult": "cybersecuritykit.malware.core.base.QuarantineResult",
    "RendezvousResult": "cybersecuritykit.malware.core.base.RendezvousResult",
    "ResilienceResult": "cybersecuritykit.malware.core.base.ResilienceResult",
    "ScanResult": "cybersecuritykit.malware.core.base.ScanResult",
    "ThrottleResult": "cybersecuritykit.malware.core.base.ThrottleResult",
    "ToyProgram": "cybersecuritykit.malware.core.base.ToyProgram",
    "TwoFactorResult": "cybersecuritykit.malware.core.base.TwoFactorResult",
    # network
    "AmplificationResult": "cybersecuritykit.network.core.base.AmplificationResult",
    "ArpCache": "cybersecuritykit.network.core.base.ArpCache",
    "ArpPacket": "cybersecuritykit.network.core.base.ArpPacket",
    "ArpPoisonResult": "cybersecuritykit.network.core.base.ArpPoisonResult",
    "AsGraph": "cybersecuritykit.network.core.base.AsGraph",
    "BackscatterResult": "cybersecuritykit.network.core.base.BackscatterResult",
    "DdosResult": "cybersecuritykit.network.core.base.DdosResult",
    "DnsPoisonResult": "cybersecuritykit.network.core.base.DnsPoisonResult",
    "FilterResult": "cybersecuritykit.network.core.base.FilterResult",
    "FirewallRule": "cybersecuritykit.network.core.base.FirewallRule",
    "HijackResult": "cybersecuritykit.network.core.base.HijackResult",
    "HostStack": "cybersecuritykit.network.core.base.HostStack",
    "MarkingResult": "cybersecuritykit.network.core.base.MarkingResult",
    "ObserverView": "cybersecuritykit.network.core.base.ObserverView",
    "Packet": "cybersecuritykit.network.core.base.Packet",
    "ReflectionResult": "cybersecuritykit.network.core.base.ReflectionResult",
    "RipUpdate": "cybersecuritykit.network.core.base.RipUpdate",
    "Route": "cybersecuritykit.network.core.base.Route",
    "RoutingTable": "cybersecuritykit.network.core.base.RoutingTable",
    "RuleAnomaly": "cybersecuritykit.network.core.base.RuleAnomaly",
    "ScanEstimate": "cybersecuritykit.network.core.base.ScanEstimate",
    "ScanOrder": "cybersecuritykit.network.core.base.ScanOrder",
    "SequencePredictionResult": "cybersecuritykit.network.core.base.SequencePredictionResult",
    "SmurfResult": "cybersecuritykit.network.core.base.SmurfResult",
    "SynFloodResult": "cybersecuritykit.network.core.base.SynFloodResult",
    "Traffic": "cybersecuritykit.network.core.base.Traffic",
    # detection
    "Alert": "cybersecuritykit.detection.core.base.Alert",
    "AuditRecord": "cybersecuritykit.detection.core.base.AuditRecord",
    "BaseRateResult": "cybersecuritykit.detection.core.base.BaseRateResult",
    "BroEvent": "cybersecuritykit.detection.core.base.BroEvent",
    "BroResult": "cybersecuritykit.detection.core.base.BroResult",
    "ClosedWorldResult": "cybersecuritykit.detection.core.base.ClosedWorldResult",
    "Confusion": "cybersecuritykit.detection.core.base.Confusion",
    "CorrelationResult": "cybersecuritykit.detection.core.base.CorrelationResult",
    "CusumResult": "cybersecuritykit.detection.core.base.CusumResult",
    "DenningResult": "cybersecuritykit.detection.core.base.DenningResult",
    "EvasionResult": "cybersecuritykit.detection.core.base.EvasionResult",
    "FeatureRule": "cybersecuritykit.detection.core.base.FeatureRule",
    "Flow": "cybersecuritykit.detection.core.base.Flow",
    "HoneypotResult": "cybersecuritykit.detection.core.base.HoneypotResult",
    "IsolationForest": "cybersecuritykit.detection.core.base.IsolationForest",
    "IsolationNode": "cybersecuritykit.detection.core.base.IsolationNode",
    "Match": "cybersecuritykit.detection.core.base.Match",
    "MetaAlert": "cybersecuritykit.detection.core.base.MetaAlert",
    "NgramModel": "cybersecuritykit.detection.core.base.NgramModel",
    "NgramScore": "cybersecuritykit.detection.core.base.NgramScore",
    "PatternAutomaton": "cybersecuritykit.detection.core.base.PatternAutomaton",
    "PolygraphSignature": "cybersecuritykit.detection.core.base.PolygraphSignature",
    "Profile": "cybersecuritykit.detection.core.base.Profile",
    "RocCurve": "cybersecuritykit.detection.core.base.RocCurve",
    "SearchResult": "cybersecuritykit.detection.core.base.SearchResult",
    "SnortResult": "cybersecuritykit.detection.core.base.SnortResult",
    "SnortRule": "cybersecuritykit.detection.core.base.SnortRule",
    "SyscallTrace": "cybersecuritykit.detection.core.base.SyscallTrace",
    "TrwDecision": "cybersecuritykit.detection.core.base.TrwDecision",
    "TrwExpectation": "cybersecuritykit.detection.core.base.TrwExpectation",
    "TrwResult": "cybersecuritykit.detection.core.base.TrwResult",
    # privacy
    "AnonymizedTable": "cybersecuritykit.privacy.core.base.AnonymizedTable",
    "CensusReconstruction": "cybersecuritykit.privacy.core.base.CensusReconstruction",
    "CensusStat": "cybersecuritykit.privacy.core.base.CensusStat",
    "CensusTables": "cybersecuritykit.privacy.core.base.CensusTables",
    "ClassificationData": "cybersecuritykit.privacy.core.base.ClassificationData",
    "DPSGDResult": "cybersecuritykit.privacy.core.base.DPSGDResult",
    "DisclosureResult": "cybersecuritykit.privacy.core.base.DisclosureResult",
    "EquivalenceClass": "cybersecuritykit.privacy.core.base.EquivalenceClass",
    "ExponentialChoice": "cybersecuritykit.privacy.core.base.ExponentialChoice",
    "GeneralizedRecord": "cybersecuritykit.privacy.core.base.GeneralizedRecord",
    "HistogramModel": "cybersecuritykit.privacy.core.base.HistogramModel",
    "HomerTest": "cybersecuritykit.privacy.core.base.HomerTest",
    "LabeledRecords": "cybersecuritykit.privacy.core.base.LabeledRecords",
    "LaplaceRelease": "cybersecuritykit.privacy.core.base.LaplaceRelease",
    "LinkageResult": "cybersecuritykit.privacy.core.base.LinkageResult",
    "MembershipAttack": "cybersecuritykit.privacy.core.base.MembershipAttack",
    "Person": "cybersecuritykit.privacy.core.base.Person",
    "PrivacyBudget": "cybersecuritykit.privacy.core.base.PrivacyBudget",
    "PrivacyLoss": "cybersecuritykit.privacy.core.base.PrivacyLoss",
    "QueryRelease": "cybersecuritykit.privacy.core.base.QueryRelease",
    "RDPAccount": "cybersecuritykit.privacy.core.base.RDPAccount",
    "RandomizedResponseResult": "cybersecuritykit.privacy.core.base.RandomizedResponseResult",
    "RapporEstimate": "cybersecuritykit.privacy.core.base.RapporEstimate",
    "RapporReports": "cybersecuritykit.privacy.core.base.RapporReports",
    "Rating": "cybersecuritykit.privacy.core.base.Rating",
    "RatingsDataset": "cybersecuritykit.privacy.core.base.RatingsDataset",
    "ReconstructionResult": "cybersecuritykit.privacy.core.base.ReconstructionResult",
    "Resident": "cybersecuritykit.privacy.core.base.Resident",
    "SparseMatch": "cybersecuritykit.privacy.core.base.SparseMatch",
    "TrackerAttack": "cybersecuritykit.privacy.core.base.TrackerAttack",
    "Uniqueness": "cybersecuritykit.privacy.core.base.Uniqueness",
    # risk
    "AdviceValue": "cybersecuritykit.risk.core.base.AdviceValue",
    "AttackGraph": "cybersecuritykit.risk.core.base.AttackGraph",
    "AttackGraphEdge": "cybersecuritykit.risk.core.base.AttackGraphEdge",
    "AttackScenario": "cybersecuritykit.risk.core.base.AttackScenario",
    "AttackTreeResult": "cybersecuritykit.risk.core.base.AttackTreeResult",
    "BAGNode": "cybersecuritykit.risk.core.base.BAGNode",
    "BAGResult": "cybersecuritykit.risk.core.base.BAGResult",
    "BasicEvent": "cybersecuritykit.risk.core.base.BasicEvent",
    "BreachFit": "cybersecuritykit.risk.core.base.BreachFit",
    "CVSSResult": "cybersecuritykit.risk.core.base.CVSSResult",
    "EPSSResult": "cybersecuritykit.risk.core.base.EPSSResult",
    "Exploit": "cybersecuritykit.risk.core.base.Exploit",
    "FAIRResult": "cybersecuritykit.risk.core.base.FAIRResult",
    "FaultTreeResult": "cybersecuritykit.risk.core.base.FaultTreeResult",
    "FreeRidingResult": "cybersecuritykit.risk.core.base.FreeRidingResult",
    "Gate": "cybersecuritykit.risk.core.base.Gate",
    "GordonLoebResult": "cybersecuritykit.risk.core.base.GordonLoebResult",
    "InsuranceResult": "cybersecuritykit.risk.core.base.InsuranceResult",
    "InterdependentSecurityResult": "cybersecuritykit.risk.core.base.InterdependentSecurityResult",
    "KillChainResult": "cybersecuritykit.risk.core.base.KillChainResult",
    "LossExpectancy": "cybersecuritykit.risk.core.base.LossExpectancy",
    "SafeguardValue": "cybersecuritykit.risk.core.base.SafeguardValue",
    "StackelbergResult": "cybersecuritykit.risk.core.base.StackelbergResult",
    "SyntheticVulnerability": "cybersecuritykit.risk.core.base.SyntheticVulnerability",
    "TargetPayoffs": "cybersecuritykit.risk.core.base.TargetPayoffs",
    "Threat": "cybersecuritykit.risk.core.base.Threat",
    "VulnerabilityWindow": "cybersecuritykit.risk.core.base.VulnerabilityWindow",
}

autodoc_default_options = {
    "members": True,
    "undoc-members": False,
    "show-inheritance": True,
}
autodoc_typehints = "description"
autodoc_member_order = "bysource"

intersphinx_mapping = {
    "python": ("https://docs.python.org/3", None),
    "matplotlib": ("https://matplotlib.org/stable/", None),
}

# Every cross-reference must resolve: a broken link is a build error.
nitpicky = True
# sphinx_gallery_conf holds a function, so Sphinx cannot cache the config.
suppress_warnings = ["config.cache"]
# Every type in the docstrings resolves through napoleon_type_aliases above or
# intersphinx, so nothing is ignored. A type alias documented as a module
# attribute rather than a class would go here as ("py:class", "<full.path>").
nitpick_ignore: list[tuple[str, str]] = []

source_suffix = {
    ".rst": "restructuredtext",
    ".md": "markdown",
}

# Single source of truth for the subpackages. Every card grid (homepage,
# api/index, examples/index, history/index, and the per-subpackage hub pages)
# and the cross-link strip atop each api/history page is generated from this
# table by _generate_subpackage_docs() below, ported from mathematicskit.
SUBPACKAGES = [
    {
        "name": "classical",
        "title": "Classical ciphers and their cryptanalysis",
        "category": "Cryptography",
        "blurb": "Substitution and transposition ciphers, frequency analysis, Kasiski and the "
        "index of coincidence, rotor machines, and Shannon's perfect secrecy and unicity "
        "distance.",
    },
    {
        "name": "symmetric",
        "title": "Block ciphers, modes and their attacks",
        "category": "Cryptography",
        "blurb": "Feistel networks and toy DES and AES, differential and linear cryptanalysis, "
        "modes of operation, padding oracles, MACs and authenticated encryption.",
    },
    {
        "name": "pqc",
        "title": "Post-quantum cryptography",
        "category": "Cryptography",
        "blurb": "Shor's and Grover's threat models, learning with errors, toy Kyber-style "
        "encryption, McEliece, and Lamport and Merkle hash-based signatures.",
    },
    {
        "name": "protocols",
        "title": "Security protocols",
        "category": "Protocols and identity",
        "blurb": "Needham-Schroeder and Lowe's attack, the Dolev-Yao attacker, Kerberos, BAN "
        "logic, and toy TLS handshakes with downgrade and replay attacks.",
    },
    {
        "name": "auth",
        "title": "Authentication",
        "category": "Protocols and identity",
        "blurb": "Password entropy and guessing, salted and slow hashing from crypt to Argon2, "
        "rainbow tables, HOTP and TOTP, and challenge-response.",
    },
    {
        "name": "access",
        "title": "Access control",
        "category": "Protocols and identity",
        "blurb": "Lampson's access matrix, Bell-LaPadula and Biba, Clark-Wilson, the HRU safety "
        "problem, role-based access control, and capability systems.",
    },
    {
        "name": "software",
        "title": "Software security",
        "category": "Systems",
        "blurb": "Stack smashing and return-oriented programming on a toy VM, canaries, W^X and "
        "ASLR, fuzzing, symbolic execution, and injection attacks.",
    },
    {
        "name": "sidechannel",
        "title": "Side channels",
        "category": "Systems",
        "blurb": "Kocher's timing attack, simple and differential power analysis on synthetic "
        "traces, cache timing, fault attacks, and constant-time countermeasures.",
    },
    {
        "name": "malware",
        "title": "Malware as epidemics",
        "category": "Systems",
        "blurb": "Cohen's undecidability result, SI and SIR worm models fitted to Morris, Code Red "
        "and Slammer, scanning strategies, botnets, and patching and quarantine.",
    },
    {
        "name": "network",
        "title": "Network security",
        "category": "Networks",
        "blurb": "Packet filters and rule conflicts, simulated port scans, SYN floods and SYN "
        "cookies, ARP and DNS spoofing, and traceback, all on synthetic traffic.",
    },
    {
        "name": "detection",
        "title": "Intrusion detection",
        "category": "Networks",
        "blurb": "Denning's IDS model, Aho-Corasick signature matching, anomaly scores, the "
        "base-rate fallacy, ROC curves, and alert correlation on synthetic logs.",
    },
    {
        "name": "privacy",
        "title": "Data privacy",
        "category": "Data and decisions",
        "blurb": "Re-identification by linkage, k-anonymity, l-diversity and t-closeness, "
        "randomized response, differential privacy and its composition, and membership "
        "inference.",
    },
    {
        "name": "risk",
        "title": "Risk and economics",
        "category": "Data and decisions",
        "blurb": "Attack trees and graphs, CVSS scoring, annualized loss expectancy, the "
        "Gordon-Loeb investment model, and Stackelberg security games.",
    },
]

for _s in SUBPACKAGES:
    _s.setdefault("history_doc", f"{_s['name']}_breakthroughs")
    _s["examples_doc"] = f"api/gallery/{_s['name']}/index"
    _s.setdefault("hero", f"_static/images/readme_{_s['name']}.png")
del _s

_CATEGORY_ORDER = [
    "Cryptography",
    "Protocols and identity",
    "Systems",
    "Networks",
    "Data and decisions",
]
_GALLERY_SUBPACKAGES = [s["name"] for s in SUBPACKAGES]
# CYBERSECURITYKIT_GALLERY=<name> executes only that domain's examples; the
# others are still rendered (so every page and cross-reference resolves) but
# not run. Unset, every example runs.
_GALLERY_ONLY = os.environ.get("CYBERSECURITYKIT_GALLERY", "")
_GALLERY_PATTERN = rf"examples/{re.escape(_GALLERY_ONLY)}/.*plot_" if _GALLERY_ONLY else r"/plot_"


def _jupyterlite_install_cell(notebook_content, notebook_filename):
    """Prepend a ``%pip install`` cell so the Pyodide kernel fetches cybersecuritykit from PyPI."""
    notebook_content["cells"].insert(
        0,
        {
            "cell_type": "code",
            "execution_count": None,
            "metadata": {},
            "outputs": [],
            "source": ["%pip install cybersecuritykit"],
        },
    )


sphinx_gallery_conf = {
    "examples_dirs": [f"../../examples/{name}" for name in _GALLERY_SUBPACKAGES],
    "gallery_dirs": [f"api/gallery/{name}" for name in _GALLERY_SUBPACKAGES],
    "filename_pattern": _GALLERY_PATTERN,
    "download_all_examples": True,
    "within_subsection_order": "FileNameSortKey",
    "remove_config_comments": True,
    "abort_on_example_error": True,
    "image_scrapers": ("matplotlib",),
    "capture_repr": (),
    # Records what each example runs, so that only a change to it reruns the example.
    "reset_modules": ("matplotlib", "seaborn", "gallery_cache.trace"),
    "reset_modules_order": "both",
    # Lets ".. minigallery::" (used throughout docs/source/history/) resolve.
    "backreferences_dir": "gen_modules/backreferences",
    "doc_module": ("cybersecuritykit",),
    # "Launch JupyterLite" button: runs the notebook in the browser on
    # Pyodide, with no server. cybersecuritykit is pure Python, so it runs there
    # unchanged once it is on PyPI.
    "jupyterlite": {
        "use_jupyter_lab": True,
        "notebook_modification_function": _jupyterlite_install_cell,
    },
    # Run the examples in one worker process per core; CYBERSECURITYKIT_GALLERY_JOBS=1
    # runs them one at a time in the Sphinx process instead.
    "parallel": int(os.environ.get("CYBERSECURITYKIT_GALLERY_JOBS", os.cpu_count() or 1)),
}

doctest_global_setup = "import cybersecuritykit as csk"

html_theme = "pydata_sphinx_theme"

# Search-engine metadata: sphinx-sitemap writes sitemap.xml with absolute
# URLs from html_baseurl, and sphinxext-opengraph adds a <meta
# name="description"> plus og:* link-preview tags from each page"s text.
# html_baseurl also gives every page a <link rel="canonical">.
html_baseurl = "https://cpoli.github.io/cybersecuritykit/"
sitemap_url_scheme = "{link}"
sitemap_excludes = [
    # Listed as the bare site root instead; see _homepage_at_site_root.
    "index.html",
    "search.html",
    "genindex.html",
    "py-modindex.html",
    "*sg_execution_times.html",
    "_modules/*",
    # Include-only fragments (card grids, nav strips), not standalone pages.
    "_generated/grid_*",
    "_generated/vars.html",
    "_generated/nav/*",
]
ogp_site_url = html_baseurl
ogp_site_name = project
ogp_image = html_baseurl + "_static/images/cybersecuritykit_logo.png"
ogp_social_cards = {"enable": False}

# Page-view counts with GoatCounter (no cookies, no personal data). One
# site, cpoli.goatcounter.com, covers every cpoli.github.io project; the
# URL path tells the kits apart.
html_js_files = [
    (
        "https://gc.zgo.at/count.js",
        {"async": "async", "data-goatcounter": "https://cpoli.goatcounter.com/count"},
    ),
]
html_title = "cybersecuritykit"
html_logo = "_static/images/cybersecuritykit_logo_transparent.png"
html_theme_options = {
    "github_url": "https://github.com/cpoli/cybersecuritykit",
    "icon_links": [
        {
            "name": "Charles Poli",
            "url": "https://cpoli.github.io/",
            "icon": "fa-solid fa-user",
            "type": "fontawesome",
        },
    ],
    "navbar_end": ["theme-switcher", "navbar-icon-links"],
    "show_toc_level": 2,
    "navigation_with_keys": True,
    "navigation_depth": 2,
    "logo": {
        "alt_text": "cybersecuritykit logo",
    },
}
html_static_path = ["_static"]
html_css_files = ["custom.css"]


def _card(link, blurb, link_title):
    """One sphinx-design grid-item-card, indented for a ``.. grid::`` block."""
    return (
        f"   .. grid-item-card:: {link_title}\n"
        f"      :link: {link}\n"
        "      :link-type: doc\n\n"
        f"      {blurb}\n\n"
    )


def _grid(cards):
    return ".. grid:: 1 2 3 3\n   :gutter: 2\n\n" + "".join(cards)


def _grouped_grid(link_fn):
    """A ``.. grid::`` per category, each preceded by a rubric heading."""
    parts = []
    for category in _CATEGORY_ORDER:
        members = [s for s in SUBPACKAGES if s["category"] == category]
        if not members:
            continue
        parts.append(f".. rubric:: {category}\n\n")
        parts.append(
            _grid([_card(link_fn(s), s["blurb"], f"cybersecuritykit.{s['name']}") for s in members])
        )
        parts.append("\n")
    return "".join(parts)


def _write(path: Path, text: str):
    # An unchanged file keeps its modification time, or Sphinx rebuilds every page using it.
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _generate_subpackage_docs(app):
    """Generate the card grids, per-subpackage hub pages, and cross-link strips.

    Runs at "builder-inited", before Sphinx reads any source file that
    includes them. Everything lands under _generated/ (gitignored), since it
    is entirely derived from SUBPACKAGES.
    """
    out = Path(app.srcdir) / "_generated"
    _write(out / "vars.rst", f".. |num_subpackages| replace:: {len(SUBPACKAGES)}\n")
    _write(out / "grid_api.rst", _grouped_grid(lambda s: f"/api/{s['name']}"))
    _write(out / "grid_examples.rst", _grouped_grid(lambda s: f"/{s['examples_doc']}"))
    _write(out / "grid_history.rst", _grouped_grid(lambda s: f"/history/{s['history_doc']}"))
    _write(out / "grid_exercises.rst", _grouped_grid(lambda s: f"/exercises/{s['name']}"))
    _write(out / "grid_hub.rst", _grouped_grid(lambda s: f"/_generated/subpackages/{s['name']}"))

    for s in SUBPACKAGES:
        name = s["name"]
        title = f"cybersecuritykit.{name}: {s['title']}"
        hero = f".. image:: /{s['hero']}\n   :align: center\n\n" if s["hero"] else ""
        cards = _grid(
            [
                _card(
                    f"/history/{s['history_doc']}",
                    "The breakthroughs behind this subpackage, linked to the implementation.",
                    "History",
                ),
                _card(f"/{s['examples_doc']}", "The runnable example gallery.", "Examples"),
                _card(f"/exercises/{name}", "Exercises with worked solutions.", "Exercises"),
                _card(f"/api/{name}", "Every public class and function.", "API reference"),
            ]
        )
        _write(
            out / "subpackages" / f"{name}.rst",
            f"{title}\n{'=' * len(title)}\n\n{hero}{s['blurb']}\n\n{cards}",
        )

        links = [
            f":doc:`cybersecuritykit.{name} hub </_generated/subpackages/{name}>`",
            f":doc:`History </history/{s['history_doc']}>`",
            f":doc:`Examples </{s['examples_doc']}>`",
            f":doc:`Exercises </exercises/{name}>`",
            f":doc:`API reference </api/{name}>`",
        ]
        _write(
            out / "nav" / f"{name}.rst", f".. container:: subpkg-nav\n\n   {' · '.join(links)}\n"
        )


def _resolve_reexport(app, env, node, contnode):
    """Resolve a py ref to a re-exported or unqualified name at its documented path.

    Objects are documented where they are defined
    (``cybersecuritykit.classical.core.base.KasiskiResult``), but docstrings refer to them as
    ``cybersecuritykit.classical.KasiskiResult`` or bare ``KasiskiResult``. Bare names are
    looked up in the current module and then each parent package.
    """
    import importlib

    if node.get("refdomain") != "py":
        return None
    target = node["reftarget"]
    module = node.get("py:module") or ""
    parts = module.split(".") if module else []
    candidates = [target] if target.startswith("cybersecuritykit.") else []
    candidates += [".".join(parts[:i] + [target]) for i in range(len(parts), 0, -1)]
    for cand in candidates:
        path = cand.split(".")
        for i in range(len(path) - 1, 0, -1):
            try:
                obj = importlib.import_module(".".join(path[:i]))
            except ImportError:
                continue
            try:
                for attr in path[i:]:
                    obj = getattr(obj, attr)
            except AttributeError:
                break
            mod = getattr(obj, "__module__", None)
            qual = getattr(obj, "__qualname__", None)
            if (
                isinstance(mod, str)
                and isinstance(qual, str)
                and mod.startswith("cybersecuritykit")
            ):
                full = f"{mod}.{qual}"
                if full != target:
                    py = env.get_domain("py")
                    return py.resolve_xref(
                        env, node["refdoc"], app.builder, node["reftype"], full, node, contnode
                    ) or py.resolve_xref(
                        env, node["refdoc"], app.builder, "obj", full, node, contnode
                    )
            break
    return None


def _homepage_at_site_root(app, pagename, templatename, context, doctree):
    """Give the homepage the site root, not /index.html, as its one address.

    External links point at the root. With index.html as the canonical URL,
    search engines treat the root as an alternate page and don't index it.
    """
    if pagename != app.config.root_doc or app.builder.name != "html":
        return
    root = app.config.html_baseurl
    context["pageurl"] = root
    context["metatags"] = context.get("metatags", "").replace(
        f'content="{root}index.html"', f'content="{root}"'
    )
    app.sitemap_links.put(("", None))


def setup(app):
    app.connect("builder-inited", _generate_subpackage_docs)
    # Before sphinx-gallery (priority 500) decides which examples to skip.
    app.connect("builder-inited", gallery_cache.refresh, priority=100)
    app.connect("build-finished", gallery_cache.save_mtimes)
    app.connect("missing-reference", _resolve_reexport)
    # After the theme and sphinxext-opengraph have set their own URLs.
    app.connect("html-page-context", _homepage_at_site_root, priority=900)
