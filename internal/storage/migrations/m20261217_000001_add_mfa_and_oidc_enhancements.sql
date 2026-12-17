CREATE TABLE IF NOT EXISTS `oidc_keys` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `private_key_pem` text NOT NULL,
  `public_jwk` text NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE `authorization_code`
  ADD COLUMN IF NOT EXISTS `code_challenge` varchar(255) DEFAULT NULL,
  ADD COLUMN IF NOT EXISTS `code_challenge_method` varchar(255) DEFAULT NULL,
  ADD COLUMN IF NOT EXISTS `nonce` varchar(255) DEFAULT NULL;

ALTER TABLE `token`
  ADD COLUMN IF NOT EXISTS `refresh_expires_at` datetime DEFAULT NULL;

CREATE TABLE IF NOT EXISTS `user_totp` (
  `user_id` int(11) NOT NULL,
  `secret` varchar(255) NOT NULL,
  `enabled` tinyint(1) NOT NULL DEFAULT 0,
  `created_at` datetime NOT NULL,
  `updated_at` datetime NOT NULL,
  PRIMARY KEY (`user_id`),
  CONSTRAINT `fk-user-totp-to-user-id` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `user_recovery_code` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `code_hash` varchar(64) NOT NULL,
  `used_at` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx-recovery-code-user-id` (`user_id`),
  CONSTRAINT `fk-user-recovery-to-user-id` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `user_passkey` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `name` varchar(64) NOT NULL,
  `credential_id` varchar(512) NOT NULL,
  `public_key` blob NOT NULL,
  `aaguid` varchar(64) NOT NULL DEFAULT '',
  `sign_count` int(10) unsigned NOT NULL DEFAULT 0,
  `transports` varchar(255) NOT NULL DEFAULT '',
  `backup_eligible` tinyint(1) NOT NULL DEFAULT 0,
  `backup_state` tinyint(1) NOT NULL DEFAULT 0,
  `last_used_at` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq-passkey-credential-id` (`credential_id`),
  KEY `idx-passkey-user-id` (`user_id`),
  CONSTRAINT `fk-user-passkey-to-user-id` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
