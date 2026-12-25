"""Structured analysis output, identical for the deterministic engine and a language model."""

from pydantic import BaseModel, ConfigDict, Field


class Statement(BaseModel):
    model_config = ConfigDict(extra="ignore")
    text: str = Field(min_length=1, max_length=1200)
    evidence: list[str] = Field(default_factory=list, max_length=20,
                                description="IDs such as evt:12 that support the statement")


class TechniqueRef(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    relevance: str = Field(default="", max_length=600)


class Analysis(BaseModel):
    model_config = ConfigDict(extra="ignore")
    summary: str = Field(min_length=1, max_length=2500)
    executive_summary: str = Field(default="", max_length=1500)
    severity_assessment: str = Field(default="", max_length=1000)
    confidence_assessment: str = Field(default="", max_length=1000)
    observed_facts: list[Statement] = Field(default_factory=list, max_length=20)
    hypotheses: list[Statement] = Field(default_factory=list, max_length=10)
    mitre_techniques: list[TechniqueRef] = Field(default_factory=list, max_length=12)
    investigation_steps: list[str] = Field(default_factory=list, max_length=20)
    response_recommendations: list[str] = Field(default_factory=list, max_length=12)
    false_positive_considerations: list[str] = Field(default_factory=list, max_length=12)
    missing_evidence: list[str] = Field(default_factory=list, max_length=12)
    limitations: list[str] = Field(default_factory=list, max_length=12)
