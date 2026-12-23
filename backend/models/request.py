from pydantic import BaseModel, Field
from typing import Optional


class AnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    html_content: Optional[str] = Field(default=None, max_length=200000)
    dom_title: Optional[str] = Field(default=None, max_length=512)
    dom_text: Optional[str] = Field(default=None, max_length=8000)
