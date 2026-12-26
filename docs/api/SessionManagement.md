# Session Management

## Refresh

- **Method:** `POST`
- **URL:** `/api/v1/auth/refresh`
- **Auth:** public (refresh token in body)

### Request

```json
{ "refresh_token": "<opaque>" }