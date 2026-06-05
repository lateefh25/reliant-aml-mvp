from pydantic import BaseModel
from typing import List

class Transaction(BaseModel):
    transaction_id: str
    amount: float
    currency: str
    timestamp: str
    location: str

class CustomerProfile(BaseModel):
    customer_id: str
    risk_score: float
    kyc_status: str
    avg_monthly_volume: float

class AMLAlert(BaseModel):
    alert_id: str
    rule_triggered: str
    severity: str
    customer: CustomerProfile
    transaction_history: List[Transaction]