# Registration

## Endpoint

- **Name:** Register a new user
- **Method:** `POST`
- **URL:** `/api/v1/auth/register`
- **Authentication:** None (public)

## Request Headers

- `Content-Type: application/json`

## Request Body

```json
{
  "email": "user@example.com",
  "password": "StrongPassword123",
  "profile": {
    "full_name": "Example User",
    "phone": "01700000000"
  }
}