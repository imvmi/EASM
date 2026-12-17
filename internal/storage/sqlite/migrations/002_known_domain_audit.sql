ALTER TABLE known_domains ADD COLUMN updated_by INTEGER REFERENCES users(id);
