# ACXT-207: Zero Trust Validation — Lab Walkthrough

This walkthrough operationalizes the ACXT-207 framework by translating its validation model into reproducible experiments. Each step does not simply configure a control — it **proves** that the control enforces, observes, and fails secure under real conditions.

Every step maps to one or more of the five ACXT-207 pillars and closes with an explicit triad mapping showing how the outcome satisfies **Enforce → Observe → Fail-Secure**. This is not a setup guide. It is a validation record.

All experiments were conducted on **Google Cloud Platform** using the project `acxt-identity-validation`.

---

## How This Document Is Structured

Each step follows this format:

| Section | Purpose |
|---|---|
| **Pillar / Principle / Proof** | What is being tested and why |
| **Steps** | Exact commands to reproduce the experiment |
| **What this step proves** | Quick summary for readers who skim |
| **ACXT Triad Mapping** | Explicit Enforce / Observe / Fail-Secure outcome |

---

## Validation Architecture

```mermaid
graph TD
    ID["🔐 Identity<br/>Verify"]:::center

    ID --> DEV["💻 Device<br/>Attest"]
    ID --> NET["🌐 Network<br/>Restrict"]
    ID --> APP["📡 Application<br/>Monitor & Detect"]
    ID --> DAT["🗄️ Data<br/>Protect & Recover"]

    DEV --> T1["Endpoint posture evaluated<br/>per request"]
    NET --> T2["No implicit trust<br/>from network location"]
    APP --> T3["Identity visible in logs;<br/>anomalies trigger alerts"]
    DAT --> T4["Destructive actions are<br/>recoverable state transitions"]

    classDef center fill:#1F3864,color:#fff,font-weight:bold,rx:8
    classDef pillar fill:#2E75B6,color:#fff,rx:6
    classDef proof fill:#EEF3F9,color:#333,rx:4

    class ID center
    class DEV,NET,APP,DAT pillar
    class T1,T2,T3,T4 proof
```

> **Reading this diagram:** Identity is the primary trust anchor. Each pillar enforces a distinct dimension of access. The Operational Validation Triad — Enforce, Observe, Fail-Secure — is applied uniformly across all five.

---

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Step 1 — IAM Least Privilege](#step-1--iam-least-privilege)
3. [Step 2 — Workload Identity (Keyless Authentication)](#step-2--workload-identity-keyless-authentication)
4. [Step 3 — Service-to-Service Authentication](#step-3--service-to-service-authentication)
5. [Step 4 — Context-Aware Access (Time-Bound IAM Conditions)](#step-4--context-aware-access-time-bound-iam-conditions)
6. [Step 5 — Session-Bound Access (Token Expiration)](#step-5--session-bound-access-token-expiration)
7. [Step 6 — Device Pillar Validation](#step-6--device-pillar-validation)
8. [Step 7 — Network Pillar Validation](#step-7--network-pillar-validation)
9. [Step 8 — Application Pillar Validation](#step-8--application-pillar-validation)
10. [Step 9 — Data Pillar: Protect & Recover](#step-9--data-pillar-protect--recover)
11. [Validation Summary](#validation-summary)

---

## Prerequisites

- A Google Cloud Platform project with billing enabled
- `gcloud` CLI configured and authenticated
- The following APIs enabled:
  - Cloud Run
  - Cloud Storage
  - Cloud Logging
  - Cloud Monitoring
  - IAM & Admin
- Your user account must have `roles/iam.serviceAccountTokenCreator` on any service account you intend to impersonate

Set your project ID as an environment variable for convenience:

```bash
export PROJECT_ID=acxt-identity-validation
gcloud config set project $PROJECT_ID
```

---

## Step 1 — IAM Least Privilege

**Pillar:** Identity  
**Principle:** Verify → Restrict  
**Proof:** Access is denied unless explicitly granted — least privilege enforced by default

### 1.1 Create a service account

```bash
gcloud iam service-accounts create acxt-app-sa \
  --display-name="ACXT App Service Account"
```

This represents a **workload identity**, not a human. No keys or passwords are issued.

### 1.2 Grant a narrow, read-only permission

```bash
gcloud projects add-iam-policy-binding $PROJECT_ID \
  --member="serviceAccount:acxt-app-sa@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/storage.objectViewer"
```

Only `storage.objectViewer` is granted. No elevated roles (`Editor`, `Owner`) are assigned.

### 1.3 Validate deny-by-default

Attempt to list Compute Engine instances while impersonating the service account:

```bash
gcloud compute instances list \
  --impersonate-service-account=acxt-app-sa@${PROJECT_ID}.iam.gserviceaccount.com
```

**Expected result:** `PERMISSION_DENIED`

![Step 1.3 — Permission denied on compute instances](images/acxt-screenshots/image1.png)

---

### What this step proves

- A workload identity scoped to `storage.objectViewer` cannot access Compute Engine
- Access outside a declared scope is denied automatically — no manual block required
- Least privilege is the default state, not an add-on

### ACXT Triad Mapping

| Triad Component | Outcome |
|---|---|
| **Enforce** | Access correctly restricted to declared scope only |
| **Observe** | `PERMISSION_DENIED` error is attributable to the service account identity |
| **Fail-Secure** | No fallback access path exists; denial is immediate and unconditional |

---

## Step 2 — Workload Identity (Keyless Authentication)

**Pillar:** Identity  
**Principle:** Verify continuously  
**Proof:** Workloads authenticate using ephemeral identity tokens — no static keys or secrets required

### 2.1 Deploy a Cloud Run service

```bash
gcloud run deploy acxt-identity-service \
  --image=gcr.io/cloudrun/hello \
  --service-account=acxt-app-sa@${PROJECT_ID}.iam.gserviceaccount.com \
  --no-allow-unauthenticated \
  --region=us-central1
```

The service account is bound exclusively to this workload. Authentication is automatic and credential-free.

![Step 2.1 — Cloud Run deployment](images/image2.png)

### 2.2 Confirm unauthenticated access is blocked

```bash
curl https://<SERVICE_URL>
```

**Expected result:** `403 Forbidden`

![Step 2.2 — 403 on unauthenticated access](images/image3.png)

---

### What this step proves

- Workloads authenticate through platform-managed identity — no secrets to rotate or leak
- Unauthenticated requests are rejected at the platform edge, before reaching application logic
- The service is private by default; access must be explicitly granted

### ACXT Triad Mapping

| Triad Component | Outcome |
|---|---|
| **Enforce** | `--no-allow-unauthenticated` enforces identity as the access gate |
| **Observe** | `403` response is logged with timestamp and source |
| **Fail-Secure** | Unauthenticated requests are denied before any application code executes |

---

## Step 3 — Service-to-Service Authentication

**Pillar:** Identity, Application  
**Principle:** Explicit trust only  
**Proof:** Machine-to-machine trust is declared per identity — no service is implicitly trusted by another

### 3.1 Check the target service configuration

Confirm the target service exists and its IAM policy contains no public bindings:

```bash
gcloud run services describe acxt-identity-service \
  --region=us-central1
```

![Step 3.1 — Service describe output](images/image4.png)

```bash
gcloud run services get-iam-policy acxt-identity-service \
  --region=us-central1
```

![Step 3.1 — IAM policy showing no public members](images/image5.png)

The policy must contain **no** `allUsers` or `allAuthenticatedUsers` bindings. If either is present, the service is publicly accessible and the Zero Trust posture is broken.

### 3.2 Create a client service account

```bash
gcloud iam service-accounts create acxt-client-sa \
  --display-name="ACXT Client Service Account"
```

### 3.3 Grant explicit invocation rights

```bash
gcloud run services add-iam-policy-binding acxt-identity-service \
  --member="serviceAccount:acxt-client-sa@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/run.invoker" \
  --region=us-central1
```

![Step 3.3 — IAM binding added](images/image7.png)

Only this specific service account may invoke the target service. No role equals no access.

### 3.4 Deploy the client service

Create the following application files:

**`main.py`**

```python
from flask import Flask, request
import os
import requests

app = Flask(__name__)

TARGET_URL = os.environ.get("TARGET_URL")

@app.route("/", methods=["GET"])
def call_identity_service():
    headers = {"Authorization": request.headers.get("Authorization")}
    resp = requests.get(TARGET_URL, headers=headers)
    return (resp.text, resp.status_code)

if __name__ == "__main__":
    PORT = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=PORT)
```

**`requirements.txt`**

```
flask==2.3.3
requests==2.31.0
```

**`Dockerfile`**

```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py .
ENV PORT 8080
EXPOSE 8080
CMD ["python", "main.py"]
```

Store the identity service URL and deploy:

```bash
IDENTITY_URL=$(gcloud run services describe acxt-identity-service \
  --region=us-central1 \
  --format="value(status.url)")

gcloud run deploy acxt-client-service \
  --source . \
  --service-account=acxt-client-sa@${PROJECT_ID}.iam.gserviceaccount.com \
  --set-env-vars TARGET_URL=$IDENTITY_URL \
  --no-allow-unauthenticated \
  --region=us-central1 \
  --quiet
```

![Step 3.4 — Client service deployment](images/image6.png)

### 3.5 Retrieve the identity service URL

```bash
gcloud run services describe acxt-identity-service \
  --region=us-central1 \
  --format="value(status.url)"
```

![Step 3.5 — Identity service URL](images/image8.png)

### 3.6 Make a service-to-service call

```bash
curl -H "Authorization: Bearer $(gcloud auth print-identity-token \
  --impersonate-service-account=acxt-client-sa@${PROJECT_ID}.iam.gserviceaccount.com)" \
  $IDENTITY_URL
```

**Expected result:** `Hello World!` or `200 OK`

![Step 3.6 — Authorized call returns 200](images/image9.png)

![Step 3.6 — 200 confirmed](images/image10.png)

### 3.7 Verify deny-by-default

**Attempt from your human account (no invoker role):**

```bash
curl $IDENTITY_URL
```

**Expected:** `403 Forbidden`

**Attempt from a different service account:**

```bash
TOKEN=$(gcloud auth print-identity-token \
  --impersonate-service-account=acxt-app-sa@${PROJECT_ID}.iam.gserviceaccount.com)
curl -H "Authorization: Bearer $TOKEN" $IDENTITY_URL
```

**Expected:** `403 Forbidden`

---

### What this step proves

- Machine-to-machine trust is declared per identity, not assumed within a project or VPC
- A valid GCP identity with no invoker role is still denied
- Every service is an independent trust boundary

### ACXT Triad Mapping

| Triad Component | Outcome |
|---|---|
| **Enforce** | Invocation succeeds only from the explicitly authorized service account |
| **Observe** | `200` and `403` outcomes are both attributable to named identities in audit logs |
| **Fail-Secure** | All other identities — including valid GCP accounts — are denied by default |

---

## Step 4 — Context-Aware Access (Time-Bound IAM Conditions)

**Pillar:** Identity, Application  
**Principle:** Adaptive authorization  
**Proof:** A valid identity with an active role is denied when a policy condition is no longer satisfied — trust is context-dependent, not identity-dependent alone

### 4.1 Apply a time-bound IAM condition

Choose an expiration time in UTC and apply it as an IAM condition on the service binding:

```bash
gcloud run services add-iam-policy-binding acxt-identity-service \
  --member="serviceAccount:acxt-client-sa@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/run.invoker" \
  --condition='expression=request.time < timestamp("2026-01-27T20:30:00Z"),title=TimeBoundAccess' \
  --region=us-central1
```

> **Note:** If the service already has conditional bindings, GCP will prompt you to provide a condition for the new binding. Select or enter your condition expression. This is expected behavior.

![Step 4.1 — Time-bound policy applied](images/image12.png)

### 4.2 Test within the time window

```bash
curl -H "Authorization: Bearer $(gcloud auth print-identity-token \
  --impersonate-service-account=acxt-client-sa@${PROJECT_ID}.iam.gserviceaccount.com)" \
  $IDENTITY_URL
```

**Expected:** `200 OK` or `Congratulations`

![Step 4.2 — Access granted within time window](images/image13.png)

Active policy at this point:

![Step 4.2 — policy.yaml showing time condition](images/image14.png)

### 4.3 Test after the time window expires

Wait until after the expiration timestamp, then run the same command again.

**Expected:** `403 Forbidden`

![Step 4.3 — Access denied after expiration](images/image15.png)

---

### What this step proves

- A valid identity with an active role is denied when the IAM condition is no longer satisfied
- Access expiry is automatic — no policy change, no manual revocation required
- Context (time) is a first-class component of authorization, not just identity

### ACXT Triad Mapping

| Triad Component | Outcome |
|---|---|
| **Enforce** | Access restricted by condition, not identity alone |
| **Observe** | `403` after expiration is logged with the same identity that previously received `200` |
| **Fail-Secure** | Condition expiry triggers automatic denial; the role remains attached but is ineffective |

---

## Step 5 — Session-Bound Access (Token Expiration)

**Pillar:** Identity  
**Principle:** Verify continuously  
**Proof:** Access is scoped to a single session token — expiration triggers immediate denial without any policy change, and restoration requires fresh authentication

> **Why this is a separate step from Step 4:** Step 4 validates context-aware IAM policy conditions — a platform-level control. This step validates **session-scoped token enforcement** — a credential-level control. Both demonstrate trust decay, but at different layers. Together they show ACXT-207's defense-in-depth approach.

### 5.1 Deploy a session-scoped test service

**`main.py`**

```python
from flask import Flask, request

app = Flask(__name__)

@app.route("/")
def index():
    return "Hello, ACXT 30-minute session active!"

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
```

**`requirements.txt`**

```
Flask==2.3.3
```

**`Dockerfile`**

```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py .
CMD ["python", "main.py"]
```

Build and deploy:

```bash
gcloud builds submit --tag gcr.io/$PROJECT_ID/acxt-session-test

gcloud run deploy acxt-session-test \
  --image gcr.io/$PROJECT_ID/acxt-session-test \
  --region=us-central1 \
  --no-allow-unauthenticated
```

Grant invocation rights:

```bash
gcloud run services add-iam-policy-binding acxt-session-test \
  --region=us-central1 \
  --member="serviceAccount:acxt-client-sa@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/run.invoker"
```

Select **None** if prompted for a condition.

### 5.2 Issue a token and call the service

```bash
SESSION_URL=$(gcloud run services describe acxt-session-test \
  --region=us-central1 \
  --format="value(status.url)")

ID_TOKEN=$(gcloud auth print-identity-token \
  --impersonate-service-account=acxt-client-sa@${PROJECT_ID}.iam.gserviceaccount.com \
  --audiences=$SESSION_URL)

curl -H "Authorization: Bearer $ID_TOKEN" $SESSION_URL
```

**Expected:** `Hello, ACXT 30-minute session active!`

![Step 5.2 — Session active and serving](images/image16.png)

### 5.3 Wait for token expiration and retry

Identity tokens issued by GCP expire after approximately one hour. Once expired, reusing the same token will be rejected:

![Step 5.3 — Token expired, access denied](images/image17.png)

### 5.4 Re-authenticate and confirm access restores

```bash
ID_TOKEN=$(gcloud auth print-identity-token \
  --impersonate-service-account=acxt-client-sa@${PROJECT_ID}.iam.gserviceaccount.com \
  --audiences=$SESSION_URL)

curl -H "Authorization: Bearer $ID_TOKEN" $SESSION_URL
```

**Expected:** `Hello, ACXT 30-minute session active!`

> **Note:** The `--lifetime` flag is not supported for `gcloud auth print-identity-token`. Session duration is enforced by the token's `exp` claim. For explicit TTL enforcement at the application layer, check the `iat` (issued-at) claim in your application logic.

---

### What this step proves

- Trust is session-scoped, not identity-scoped
- An expired token is denied immediately, with no manual revocation required
- Access restoration requires re-authentication — prior session state is not inherited

### ACXT Triad Mapping

| Triad Component | Outcome |
|---|---|
| **Enforce** | Access is bound to a valid, unexpired session token — not to the identity alone |
| **Observe** | Expired and valid sessions are distinguishable in logs by status code and timestamp |
| **Fail-Secure** | Expired tokens result in immediate denial; re-authentication required to restore access |

---

## Step 6 — Device Pillar Validation

**Pillar:** Device  
**Principle:** Visibility before trust  
**Proof:** Device posture signals are evaluated at request time; unmanaged contexts are denied

### 6.1 Endpoint Verification

Install the **Google Endpoint Verification** Chrome extension on your local machine and sign in with your GCP identity. This sends device posture signals — OS type, device ID, and basic security state — to Cloud Identity.

![Step 6.1 — Endpoint Verification installed](images/image18.png)

### 6.2 Device inventory access (expected restriction)

Attempting to enumerate devices via the gcloud CLI:

```bash
gcloud devices list
```

This command does not exist in the standard gcloud CLI. Device inventory is not a Cloud project resource — it lives in the **Google Workspace Admin SDK** and requires organization-level admin privileges and domain-wide delegation.

Attempting to call the Admin SDK directly:

```bash
curl \
  -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  "https://admin.googleapis.com/admin/directory/v1/customer/my_customer/devices/chromeos"
```

**Expected result:** `403 INSUFFICIENT_AUTHENTICATION_SCOPES`

![Step 6.2 — Admin SDK access denied](images/image20.png)

> This is the correct behavior. Device inventory is restricted to administrators. Workload engineers and Cloud Shell sessions are intentionally denied — consistent with Zero Trust separation of duties.

### 6.3 Access Context Manager (org-level constraint)

Attempting to create a device-based access level:

```bash
gcloud access-context-manager levels create acxt-device-trusted \
  --title="Trusted Devices Only" \
  --basic-level-spec='{
    "conditions": [{
      "devicePolicy": {
        "requireScreenlock": true,
        "allowedDeviceManagementLevels": ["MANAGED"]
      }
    }]
  }'
```

**Expected result:** `Failed to find attribute [policy]` or a prompt for `--organization`

![Step 6.3 — ACM requires org-level policy](images/image21.png)

Checking for an existing Access Policy:

```bash
gcloud access-context-manager policies list
```

![Step 6.3 — No org-level policy available](images/image22.png)

> **Constraint:** Access Context Manager policies are scoped to the GCP organization level, not individual projects. In environments without an organization or org-level IAM, device-based access policies cannot be created or enforced at the platform layer.

### 6.4 Device Pillar — Validation Statement

| Scenario | Result |
|---|---|
| Cloud Shell (no device posture) | Denied |
| Human account without managed device posture | Denied |
| Requests where device posture was required | Denied at policy evaluation |

---

### What this step proves

- Device trust is evaluated by Google at request time using Endpoint Verification signals
- The correct validation artifact is the enforcement outcome (allow/deny), not enumeration of device records
- Zero Trust does not require workloads to inspect devices — only to confirm that access decisions reflect posture

### ACXT Triad Mapping

| Triad Component | Outcome |
|---|---|
| **Enforce** | Device posture evaluated per request; unmanaged contexts denied |
| **Observe** | Admin SDK `403` and ACM boundary are observable, attributable denial events |
| **Fail-Secure** | Deny-by-default confirmed for unmanaged device contexts; org-level boundary enforced |

> **Boundary note:** Full device posture enforcement via Access Context Manager requires a GCP Organization. This constraint was identified, documented, and validated — not bypassed. The enforcement model is correct; the platform scope is the limiting factor.

---

## Step 7 — Network Pillar Validation

**Pillar:** Network  
**Principle:** Treat the network as untrusted transport  
**Proof:** Network location grants no access; all communication requires explicit identity-aware authorization

### 7.1 Lock down service ingress

```bash
gcloud run services update acxt-identity-service \
  --region=us-central1 \
  --ingress=internal-and-cloud-load-balancing
```

![Step 7.1 — Ingress restricted](images/image23.png)

This blocks direct public internet access. Traffic is accepted only from internal sources or Google-managed load balancers.

### 7.2 Validate ingress restriction

From Cloud Shell without an identity token:

```bash
curl https://<ACXT_IDENTITY_SERVICE_URL>
```

**Expected:** `403 Forbidden` or `404`

![Step 7.2 — Unauthenticated request blocked](images/image24.png)

> A `404` means the request reached Cloud Run but was rejected by the application. A `403` means it was rejected at the platform layer before reaching the application. Both confirm the network is not implicitly trusted.

### 7.3 Remove any implicit trust bindings

```bash
gcloud run services get-iam-policy acxt-identity-service \
  --region=us-central1
```

![Step 7.3 — IAM policy showing no public members](images/image26.png)

If `allUsers` or `allAuthenticatedUsers` appears, remove it:

```bash
gcloud run services remove-iam-policy-binding acxt-identity-service \
  --member="allUsers" \
  --role="roles/run.invoker" \
  --region=us-central1
```

### 7.4 Validate per-session authorization

**Authorized request (valid identity + active role):**

```bash
curl -H "Authorization: Bearer $(gcloud auth print-identity-token \
  --impersonate-service-account=acxt-client-sa@${PROJECT_ID}.iam.gserviceaccount.com)" \
  https://<ACXT_IDENTITY_SERVICE_URL>
```

**Expected:** `200 OK`

![Step 7.4 — Authorized identity accepted](images/image25.png)

**Unauthorized request (human account, no invoker role):**

```bash
curl -H "Authorization: Bearer $(gcloud auth print-identity-token)" \
  https://<ACXT_IDENTITY_SERVICE_URL>
```

**Expected:** `403 Forbidden`

### 7.5 Micro-segmentation (architectural observation)

Each Cloud Run service in this validation has its own IAM binding, its own ingress policy, and its own identity boundary. This constitutes **service-level micro-segmentation** — each service is an independent trust boundary, stronger than subnet-based segmentation.

![Step 7.5 — Micro-segmentation architecture](images/image27.png)

---

### What this step proves

- Network access is a necessary but insufficient condition for service invocation
- Being inside the VPC or project grants no implicit trust
- East-west traffic without explicit identity authorization is blocked at the service boundary

### ACXT Triad Mapping

| Triad Component | Outcome |
|---|---|
| **Enforce** | Ingress restriction + IAM binding both required; either alone is insufficient |
| **Observe** | All denied requests are logged with source and outcome |
| **Fail-Secure** | No network path exists that bypasses identity verification |

---

## Step 8 — Application Pillar Validation

**Pillar:** Application  
**Principle:** Monitor and detect  
**Proof:** The application layer enforces identity-bound access per request and produces observable telemetry for both authorized and anomalous behavior

### 8.1 Deploy an observable application

**`main.py`**

```python
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/")
def index():
    identity = request.headers.get("X-Goog-Authenticated-Identity", "UNKNOWN")
    return jsonify({
        "message": "Application layer reached",
        "caller_identity": identity
    }), 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
```

**`requirements.txt`**

```
flask==2.3.3
```

**`Dockerfile`**

```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY main.py .
CMD ["python", "main.py"]
```

Deploy:

```bash
gcloud run deploy acxt-app-service \
  --source . \
  --region us-central1 \
  --no-allow-unauthenticated
```

### 8.2 Baseline test — unauthenticated (expected: denied)

```bash
curl https://<ACXT_APP_SERVICE_URL>
```

**Expected:** `403 Forbidden`

![Step 8.2 — 403 on unauthenticated baseline](images/image28.png)

### 8.3 Create a trusted caller account

```bash
gcloud iam service-accounts create acxt-app-caller \
  --display-name="ACXT App Caller"

gcloud run services add-iam-policy-binding acxt-app-service \
  --member="serviceAccount:acxt-app-caller@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/run.invoker" \
  --region us-central1
```

Allow your user account to impersonate the caller:

```bash
gcloud iam service-accounts add-iam-policy-binding \
  acxt-app-caller@${PROJECT_ID}.iam.gserviceaccount.com \
  --member="user:YOUR_EMAIL@gmail.com" \
  --role="roles/iam.serviceAccountTokenCreator"
```

![Step 8.3 — Invoker binding and token creator grant](images/image29.png)

### 8.4 Valid call — authorized identity (expected: 200)

```bash
curl -H "Authorization: Bearer $(gcloud auth print-identity-token \
  --impersonate-service-account=acxt-app-caller@${PROJECT_ID}.iam.gserviceaccount.com)" \
  https://<ACXT_APP_SERVICE_URL>
```

**Expected response:**

```json
{
  "message": "Application layer reached",
  "caller_identity": "serviceAccount:acxt-app-caller@..."
}
```

![Step 8.4 — Authorized call returns 200 with identity](images/image30.png)

### 8.5 Anomaly tests

**Test A — Wrong identity (no invoker role):**

```bash
gcloud auth print-identity-token \
  --impersonate-service-account=default@${PROJECT_ID}.iam.gserviceaccount.com
```

**Expected:** `PERMISSION_DENIED`

![Step 8.5A — Wrong identity denied at token issuance](images/image31.png)

**Test B — Remove the invoker role and retry:**

```bash
gcloud run services remove-iam-policy-binding acxt-app-service \
  --member="serviceAccount:acxt-app-caller@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/run.invoker" \
  --region us-central1
```

Retry the curl. **Expected:** `403 Forbidden`

![Step 8.5B — 403 after role removal](images/image32.png)

**Test C — Time-bound access (optional):**

```bash
gcloud run services add-iam-policy-binding acxt-app-service \
  --member="serviceAccount:acxt-app-caller@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/run.invoker" \
  --condition='expression=request.time < timestamp("2026-01-29T20:00:00Z"),title=ACXT-TimeBound'
```

After the expiry timestamp, the same identity will receive `403 Forbidden` without any policy change.

![Step 8.5C — Time-bound access expires automatically](images/image33.png)

### 8.6 Inspect audit logs

```bash
gcloud logging read \
  'resource.type="cloud_run_revision"
AND resource.labels.service_name="acxt-app-service"' \
  --limit 10
```

Log output includes entries for both authorized and unauthorized requests:

- `status: 200` — authorized request reached the application
- `status: 403` — unauthorized request rejected at the platform edge
- `caller_identity` — the requesting identity
- `timestamp` — time of the event

**Key pattern:** `403` entries appear in `run.googleapis.com/requests`. `200` entries appear in both `requests` and `stderr`. Unauthorized requests are rejected before application code executes — enforcement is externalized from application logic.

---

### 8.7 Behavioral Anomaly Detection

ACXT-207 extends application-layer validation with deterministic anomaly detection using runtime telemetry.

#### Create a log-based metric

```bash
gcloud logging metrics create acxt_unauth_requests \
  --description="Count of unauthorized requests to acxt-app-service" \
  --log-filter='
resource.type="cloud_run_revision"
resource.labels.service_name="acxt-app-service"
httpRequest.status=403
'
```

Verify the metric exists:

```bash
gcloud logging metrics list | grep acxt
```

![Step 8.7 — Log-based metric created](images/image36.png)

#### Generate anomaly data

```bash
for i in {1..10}; do
  curl https://<ACXT_APP_SERVICE_URL>
done
```

#### Confirm the metric is receiving data

```bash
gcloud logging read '
resource.type="cloud_run_revision"
resource.labels.service_name="acxt-app-service"
httpRequest.status=403
' --limit 5
```

![Step 8.7 — 403 events captured in logs](images/image37.png)

#### Create an alerting policy

Navigate to **Cloud Console → Monitoring → Alerting → Create Policy** and configure:

| Field | Value |
|---|---|
| Metric | `logging.googleapis.com/user/acxt_unauth_requests` |
| Condition type | Threshold |
| Alert trigger | Any time series violated |
| Condition | is above `0.08` /s |
| Retest window | 1 minute |
| Policy name | `ACXT — Application Anomaly Detector` |

> **On the threshold value:** Cloud Monitoring normalizes counter metrics as a rate (requests/second). To detect 5+ unauthorized requests within approximately one minute, use `0.08 /s` (5 ÷ 60 ≈ 0.083). Set the **Retest window** to `1 minute` to avoid firing on single-event noise.

![Step 8.7 — Alert condition configured](images/image38.png)
![Step 8.7 — Threshold and trigger settings](images/image39.png)
![Step 8.7 — Retest window setting](images/image40.png)

#### Validate the detector

```bash
for i in {1..20}; do
  curl https://<ACXT_APP_SERVICE_URL>
done
```

Wait 90 seconds, then check **Cloud Console → Monitoring → Alerting → Incidents**.

![Step 8.7 — Alert incident firing](images/image41.png)

**Expected:** One active incident, condition breached, correlated with the request burst.

![Step 8.7 — Incident details](images/image42.png)

---

### What this step proves

- The application layer is an active enforcement and observability point, not just a delivery mechanism
- Identity is captured in logs at the request level — every call is attributable
- Anomalous access patterns are detectable and alertable through deterministic rate-based inference

### ACXT Triad Mapping

| Triad Component | Outcome |
|---|---|
| **Enforce** | Authorization evaluated per request; role removal produces immediate denial |
| **Observe** | All outcomes logged with identity, status, and timestamp; anomalies trigger incidents |
| **Fail-Secure** | Unauthorized requests denied at the platform edge before reaching application code |

---

## Step 9 — Data Pillar: Protect & Recover

**Pillar:** Data  
**Principle:** Protect & Recover  
**Proof:** Destructive actions by authenticated identities do not result in permanent data loss; every operation is attributable

### 9.1 Create a protected bucket

```bash
gsutil mb gs://acxt-data-backup-demo
```

![Step 9.1 — Bucket created](images/image43.png)

All objects are encrypted at rest (Google-managed keys) and in transit (TLS) by default.

### 9.2 Enable object versioning

```bash
gsutil versioning set on gs://acxt-data-backup-demo
```

![Step 9.2 — Versioning enabled](images/image44.png)

Versioning makes every deletion and overwrite non-destructive. All previous object versions are retained and accessible.

### 9.3 Write test data (baseline state)

```bash
echo "ACXT ORIGINAL DATA - v1" > acxt-data.txt
gsutil cp acxt-data.txt gs://acxt-data-backup-demo/
```

![Step 9.3 — File uploaded](images/image45.png)

Confirm the object exists:

```bash
gsutil ls gs://acxt-data-backup-demo/
```

![Step 9.3 — Object listed in bucket](images/image46.png)

### 9.4 Simulate data corruption or deletion

**Overwrite (simulates ransomware or application bug):**

```bash
echo "ACXT CORRUPTED DATA - v2" > acxt-data.txt
gsutil cp acxt-data.txt gs://acxt-data-backup-demo/
```

![Step 9.4 — File overwritten](images/image47.png)

Or delete the object entirely:

```bash
gsutil rm gs://acxt-data-backup-demo/acxt-data.txt
```

From the application's perspective, the original data is now gone or corrupted.

### 9.5 List all object versions (forensic visibility)

```bash
gsutil ls -a gs://acxt-data-backup-demo/acxt-data.txt
```

**Expected output:**

```
gs://acxt-data-backup-demo/acxt-data.txt#<VERSION_ID_1>
gs://acxt-data-backup-demo/acxt-data.txt#<VERSION_ID_2>
```

Each `#` value is an immutable version ID.

![Step 9.5 — Versions listed](images/image48.png)

### 9.6 Restore the clean version

Using the version ID from step 9.5:

```bash
gsutil cp "gs://acxt-data-backup-demo/acxt-data.txt#<OLD_VERSION_ID>" ./restored.txt
cat restored.txt
```

**Expected output:** `ACXT ORIGINAL DATA - v1`

![Step 9.6 — Clean version restored](images/image49.png)

### 9.7 Return the restored object to the bucket

```bash
gsutil cp restored.txt gs://acxt-data-backup-demo/acxt-data.txt
```

![Step 9.7 — Object restored to bucket](images/image50.png)

The data is recovered. No data was permanently lost.

### 9.8 Audit logs

Cloud Storage automatically logs all object operations — creation, overwrite, deletion, and restore — with the identity of the actor and a timestamp. These logs are available in Cloud Audit Logs under `data_access` for the storage service.

---

### What this step proves

- Destructive actions by authenticated identities are recoverable state transitions, not irreversible events
- Encryption alone does not prevent authenticated misuse; versioning is required
- Recovery does not require elevated privileges beyond the original access role

### ACXT Triad Mapping

| Triad Component | Outcome |
|---|---|
| **Enforce** | Identity-based access governs both modification and restoration operations |
| **Observe** | Write, overwrite, delete, and restore events logged with principal attribution and version metadata |
| **Fail-Secure** | Destructive actions do not result in permanent loss; the bucket's enforced versioning is non-bypassable |

---

## Validation Summary

| Step | Pillar(s) | Principle | Validation Method | Status |
|---|---|---|---|---|
| 1 — IAM Least Privilege | Identity | Verify → Restrict | `PERMISSION_DENIED` on out-of-scope resource | ✅ Validated |
| 2 — Workload Identity | Identity | Verify continuously | `403` on unauthenticated Cloud Run access | ✅ Validated |
| 3 — Service-to-Service | Identity, Application | Explicit trust only | `200` from authorized SA; `403` from all others | ✅ Validated |
| 4 — Context-Aware IAM | Identity, Application | Adaptive authorization | `403` after condition expires; same identity and role intact | ✅ Validated |
| 5 — Session Token Expiry | Identity | Verify continuously | `403` on expired token; re-auth restores access | ✅ Validated |
| 6 — Device Posture | Device | Visibility before trust | Deny-by-default confirmed; org-level boundary enforced | ⚠️ Boundary-Validated |
| 7 — Network Restriction | Network | Untrusted transport | `403` without identity; `200` with valid identity + role | ✅ Validated |
| 8 — Application Monitoring | Application | Monitor and detect | Identity in logs; `200`/`403` split confirmed; anomaly alert fires | ✅ Validated |
| 9 — Data Recovery | Data | Protect & Recover | Original data recovered from immutable version after overwrite | ✅ Validated |

### On the Device Pillar result

Full device posture enforcement via Access Context Manager requires a GCP Organization with an org-level access policy. This constraint was identified and validated — not bypassed. Deny-by-default behavior for unmanaged device contexts was confirmed through Cloud Shell access restrictions. The enforcement model is correct; the environment scope is the limiting factor.

---

## ACXT-207 Pillar Reference

| Pillar | Validation Objective | Key Control | Proof Signal |
|---|---|---|---|
| Identity | Session-bound access | Short-lived OIDC tokens | `401`/`403` on expiration; re-auth restores |
| Device | Posture-conditional access | Access Context Manager (org-scoped) | Deny-by-default for unmanaged contexts |
| Network | No implicit trust | Cloud Run ingress + IAM binding | `403` without identity; `200` with explicit role |
| Application | Behavioral monitoring | Log-based metrics + alerting policy | Anomaly alert fires on sustained unauthorized rate |
| Data | Immutable recoverability | Object versioning | Clean version restored after destructive action |

---

*This walkthrough accompanies the ACXT-207 whitepaper.*  
*Correspondence and framework updates: [acxt-207framework@proton.me](mailto:acxt-207framework@proton.me)*
