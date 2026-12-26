INSERT INTO roles (name, description)
VALUES ('user', 'Default role for all registered users')
ON CONFLICT (name) DO NOTHING;
