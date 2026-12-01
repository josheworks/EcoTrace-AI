"""EcoTrace optimization modules."""

from ecotrace.optimization.advisor import (
    OptimizationAdvisor,
    OptimizationCategory,
    StructuredRecommendation,
)
from ecotrace.optimization.measurement import OptimizationComparison, OptimizationMeasurer
from ecotrace.optimization.optimizer import Optimizer
from ecotrace.optimization.recommendations import RecommendationEngine
from ecotrace.optimization.strategies import (
    CachingStrategy,
    ModelDowngradeStrategy,
    OptimizationStrategy,
)

__all__ = [
    "Optimizer",
    "RecommendationEngine",
    "OptimizationStrategy",
    "CachingStrategy",
    "ModelDowngradeStrategy",
    "OptimizationAdvisor",
    "OptimizationCategory",
    "StructuredRecommendation",
    "OptimizationMeasurer",
    "OptimizationComparison",
]
