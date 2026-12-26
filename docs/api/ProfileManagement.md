# Profile Management

Profiles are stored separately from authentication identity (`users` table).
Project-specific fields live in the `extra` JSONB column so each project can
customize without changing the auth core.

## Get current profile

- **Method:** `GET`
- **URL:** `/api/v1/profile`
- **Auth:** Bearer access token

### Response `200`

```json
{
  "success": true,
  "message": "OK.",
  "data": {
    "user_id": 2,
    "full_name": "Bob Example",
    "phone": "+8801711111111",
    "extra": {
      "student_id": "2024001",
      "department": "Applied Mathematics"
    },
    "updated_at": "2026-12-26T14:30:00Z"
  }
}