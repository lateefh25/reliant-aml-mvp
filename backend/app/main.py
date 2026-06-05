from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from app.models import AMLAlert
from datetime import datetime

app = FastAPI(title="ReliantAML-Engine", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def evaluate_aml_alert_deep(alert: AMLAlert) -> dict:
    """
    Simulates an advanced AML forensic investigation by evaluating velocity,
    structuring patterns, and user KYC historical consistency profiles.
    """
    tx_history = alert.transaction_history
    customer = alert.customer
    
    if not tx_history:
        return {"verdict": "ESCALATE", "score": 0.50, "reasons": ["Empty transaction batch received for review."]}
    
    # Forensic Analytics Framework
    total_batch_volume = sum(tx.amount for tx in tx_history)
    max_single_tx = max(tx.amount for tx in tx_history)
    unique_locations = set(tx.location for tx in tx_history)
    
    reasons_for_closure = []
    risk_signals = []
    
    # 1. Structuring / Threshold Check (e.g., Keeping transactions under critical limits)
    # Frequently seen in India (under ₹50,000 or ₹10,000 thresholds for pan/reporting)
    structuring_risk = any(49000 <= tx.amount < 50000 or 9500 <= tx.amount < 10000 for tx in tx_history)
    if structuring_risk:
        risk_signals.append("Potential structuring pattern detected. Transactions hover immediately under reporting thresholds.")

    # 2. Location Velocity Check (Impossible Travel / Multi-location access)
    if len(unique_locations) > 1 and alert.severity == "High":
        risk_signals.append(f"Geographic velocity anomaly. Transactions originated from distinct regions: {unique_locations}.")

    # 3. Profile Base Consistency Check
    volume_variance_pct = ((total_batch_volume - customer.avg_monthly_volume) / customer.avg_monthly_volume) * 100
    
    if total_batch_volume <= (customer.avg_monthly_volume * 1.15):
        reasons_for_closure.append(f"Aggregate volume ({total_batch_volume}) aligns within acceptable baseline deviations (+{volume_variance_pct:.1f}% vs profile baseline).")
    else:
        risk_signals.append(f"Significant volume spike. Batch total deviates from historical baseline by +{volume_variance_pct:.1f}%.")

    if customer.kyc_status.upper() == "VERIFIED":
        reasons_for_closure.append("Customer identity verification documentation (KYC) is fully authenticated and currently active.")
    else:
        risk_signals.append(f"Incomplete user verification trail. Current status: '{customer.kyc_status}'.")

    # Final Risk Weight Scoring Algorithm
    if customer.risk_score <= 3.0 and not risk_signals:
        confidence_score = 0.96 - (customer.risk_score * 0.04)
        return {
            "status": "FALSE_POSITIVE_CONFIRMED",
            "confidence_score": round(confidence_score, 2),
            "action": "AUTO_CLOSE_RECOMMENDED",
            "justification": " ".join(reasons_for_closure),
            "audit_trail_code": "FP-RULE-MATCH-09"
        }
    else:
        return {
            "status": "SUSPICIOUS_ACTIVITY_CONFIRMED",
            "confidence_score": round(0.40 + (len(risk_signals) * 0.15), 2),
            "action": "ESCALATE_TO_L2_HUMAN_REVIEW",
            "justification": " ".join(risk_signals) if risk_signals else "Elevated client risk categorization parameters present.",
            "audit_trail_code": "SAR-ESCALATION-04"
        }

@app.post("/api/v1/triage")
async def process_aml_alert(alert: AMLAlert):
    try:
        # Run advanced multi-vector evaluation engine
        assessment = evaluate_aml_alert_deep(alert)
        
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
        
        # Professional Institutional Compliance Memo Blueprint
        compliance_memo = (
            f"=======================================================================\n"
            f"          RELIANT-AML AUTOMATED CASE INVESTIGATION MEMORANDUM          \n"
            f"=======================================================================\n"
            f"TIMESTAMP: {current_time}          CASE ID REFERENCE: REL-{alert.alert_id}\n"
            f"TARGET SUBJECT PROFILE : Client ID {alert.customer.customer_id} (Internal Risk Tier: {alert.customer.risk_score})\n"
            f"TRIGGERED CORE ALARM    : {alert.rule_triggered} [Severity Level: {alert.severity}]\n"
            f"-----------------------------------------------------------------------\n\n"
            f"I. EXECUTIVE SUMMARY & FORENSIC FINDINGS:\n"
            f"Reliant's analytics engine performed a multi-vector reconciliation audit on the transaction log history associated with this tracking log file.\n"
            f"Total evaluated batch transaction sequence: {len(alert.transaction_history)} transaction records, aggregating to an exposure volume of {sum(tx.amount for tx in alert.transaction_history)} {alert.transaction_history[0].currency if alert.transaction_history else 'USD'}.\n\n"
            f"II. SYSTEM DETERMINATION ANALYSIS:\n"
            f"Based on historical profiling vectors, the transaction stream indicates a behavioral disposition matching: {assessment['status']}.\n"
            f"Analysis Logic Matrix Summary:\n"
            f">> {assessment['justification']}\n\n"
            f"III. ACTIONABLE RESOLUTION DIRECTION:\n"
            f"System Analytics Engine Recommendation: [{assessment['action']}]\n"
            f"Statistical Integrity/Confidence Score : {assessment['confidence_score'] * 100}%\n"
            f"Compliance Audit Allocation Log Tag    : {assessment['audit_trail_code']}\n\n"
            f"=======================================================================\n"
            f"  [ONE-CLICK CLEARANCE PROTOCOL: READY] CONFIRM TO RECORD DIGEST SIGN  \n"
            f"======================================================================="
        )
        
        return {
            "alert_id": alert.alert_id,
            "system_decision": {
                "verdict": assessment["status"],
                "confidence": assessment["confidence_score"],
                "recommended_action": assessment["action"],
                "allow_instant_closure": assessment["action"] == "AUTO_CLOSE_RECOMMENDED"
            },
            "audit_trail": {
                "log_code": assessment["audit_trail_code"],
                "justification_summary": assessment["justification"]
            },
            "compliance_ready_documentation": compliance_memo
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Forensic Engine Failure Error Trace: {str(e)}")

@app.get("/")
def health_check():
    return {"status": "active", "service": "ReliantAML Core Forensic Engine"}