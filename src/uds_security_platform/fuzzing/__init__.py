"""Advanced fuzzing framework for UDS Security Platform.

Provides professional-grade fuzzing capabilities with:
- Pluggable mutation engine with adaptive strategy selection
- State-aware session management
- Campaign persistence and pause/resume
- Coverage tracking
- Multi-detector anomaly detection
"""

from .async_runner import AsyncCampaignRunner
from .campaign import (
    Campaign,
    CampaignConfig,
    CampaignManager,
    CampaignStatus,
    FuzzCase,
    FuzzResult,
)
from .coverage import ProtocolCoverage
from .crash_detector import (
    AnomalyDetector,
    AnomalyRecord,
    CrashDetector,
    ExceptionCrashDetector,
    MalformedResponseDetector,
    TimeoutDetector,
    TimingAnomalyDetector,
    UnexpectedPositiveResponseDetector,
)
from .fuzzers import (
    BaseFuzzer,
    IsoTpLayerFuzzer,
    LengthFuzzer,
    PayloadMutationFuzzer,
    ProgrammingFuzzer,
    ProtocolRobustnessFuzzer,
    SecurityAccessFuzzer,
    ServiceFuzzer,
    StateAwareFuzzer,
    StateContext,
    SubfunctionFuzzer,
)
from .mutation import (
    BitFlipStrategy,
    BoundaryValueStrategy,
    ByteFlipStrategy,
    DeleteByteStrategy,
    DuplicateSliceStrategy,
    InsertByteStrategy,
    Int16Mutation,
    LengthMutationStrategy,
    MagicByteStrategy,
    MutationEngine,
    MutationStrategy,
    PaddingStrategy,
    RandomByteStrategy,
    ServiceIdMutationStrategy,
    TruncateStrategy,
)
from .replay import SequenceMinimizer, replay_campaign, replay_cases

__all__ = [
    # Campaign management
    "Campaign",
    "AsyncCampaignRunner",
    "SequenceMinimizer",
    "replay_campaign",
    "replay_cases",
    "CampaignConfig",
    "CampaignManager",
    "CampaignStatus",
    "FuzzCase",
    "FuzzResult",
    # Coverage
    "ProtocolCoverage",
    # Crash/anomaly detection
    "AnomalyDetector",
    "AnomalyRecord",
    "CrashDetector",
    "ExceptionCrashDetector",
    "MalformedResponseDetector",
    "TimeoutDetector",
    "TimingAnomalyDetector",
    "UnexpectedPositiveResponseDetector",
    # Fuzzers
    "BaseFuzzer",
    "IsoTpLayerFuzzer",
    "LengthFuzzer",
    "PayloadMutationFuzzer",
    "ProgrammingFuzzer",
    "ProtocolRobustnessFuzzer",
    "SecurityAccessFuzzer",
    "ServiceFuzzer",
    "StateAwareFuzzer",
    "StateContext",
    "SubfunctionFuzzer",
    # Mutation engine
    "BitFlipStrategy",
    "BoundaryValueStrategy",
    "ByteFlipStrategy",
    "DeleteByteStrategy",
    "DuplicateSliceStrategy",
    "InsertByteStrategy",
    "Int16Mutation",
    "LengthMutationStrategy",
    "MagicByteStrategy",
    "MutationEngine",
    "MutationStrategy",
    "PaddingStrategy",
    "RandomByteStrategy",
    "ServiceIdMutationStrategy",
    "TruncateStrategy",
]
