# Account Security

## Change password

- **Method:** `POST`
- **URL:** `/api/v1/auth/change-password`
- **Auth:** Bearer access token

### Request

```json
{
  "current_password": "OldPassword123",
  "new_password": "NewPassword456"
}