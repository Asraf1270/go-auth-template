# Health Check

## Liveness

- **Method:** `GET`
- **URL:** `/health`
- **Auth:** none

### Response `200`

```json
{ "success": true, "message": "OK" }
Readiness
Method: GET

URL: /ready

Auth: none

Response 200
json
{ "success": true, "message": "Ready" }
Notes
/health is for container liveness probes. It never touches the database.

/ready is for readiness probes. Currently it does the same check as
/health; if you want a DB ping, add it here.

Both endpoints are not rate-limited.

Both respond with the standard security headers.

Deployment usage
yaml
livenessProbe:
  httpGet: { path: /health, port: 8080 }
  initialDelaySeconds: 5
  periodSeconds: 30

readinessProbe:
  httpGet: { path: /ready, port: 8080 }
  initialDelaySeconds: 2
  periodSeconds: 10