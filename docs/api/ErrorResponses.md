# Error Responses

All errors use the standard envelope:

```json
{
  "success": false,
  "message": "Human-readable message."
}
Validation errors include field-level details:

json
{
  "success": false,
  "message": "Validation failed.",
  "errors": [
    { "field": "Email", "message": "..." }
  ]
}
Status code reference
Status	When	Notes
200	Success	
201	Resource created	Registration
204	No content	Reserved
400	Malformed JSON or unknown field	Request could not be parsed
401	Unauthorized	Missing/invalid/expired token, invalid credentials
403	Forbidden	Account inactive, insufficient role, missing auth context
404	Not found	Resource missing or belongs to another user
409	Conflict	Duplicate email
422	Validation failed	Field-level errors in errors
429	Rate limited	Retry-After header present
500	Internal server error	Generic message; real error logged server-side
Common error messages
Message	Status	When
Invalid request body.	400	JSON decode error / unknown field
Invalid email or password.	401	Login failure (wrong password, unknown email)
Access token has expired.	401	Expired JWT
Invalid access token.	401	Bad signature, wrong alg, wrong issuer/audience
Missing or malformed Authorization header.	401	No or non-Bearer Authorization header
Account is not active.	403	Status ≠ active
Insufficient permissions.	403	Role check failed
Session not found.	404	Revoke target missing or not owned
Email is already registered.	409	Duplicate email on register
Validation failed.	422	Validator errors present in errors
Password does not meet requirements.	422	Password fails policy
New password must differ from current password.	422	Change-password same-as-current
At least one field is required.	422	Empty PATCH /profile
Too many failed attempts. Try again later.	429	Identifier throttle
Too many requests. Try again later.	429	IP rate limit
Internal server error.	500	Unexpected server error
Rules
Never include database errors, stack traces, or internal identifiers in the
response body.

The server logs the real error and responds with a generic message.

Callers should treat any 5xx as retryable with backoff.

Callers should not branch on exact error message strings — use HTTP status
codes plus success/errors shape.