CREATE TABLE IF NOT EXISTS `image` (
  `id` varchar(255) NOT NULL,
  `path` varchar(255) NOT NULL,
  `uploaded` tinyint(1) DEFAULT 0,
  `user_id` int(11) NOT NULL,
  `created_at` datetime NOT NULL,
  `updated_at` datetime NOT NULL,
  PRIMARY KEY (`id`),
  CONSTRAINT `fk-user-id-to-images` FOREIGN KEY (`user_id`) REFERENCES `user` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE `user` ADD CONSTRAINT `fk-user-face-to-image-id` FOREIGN KEY (`face_id`) REFERENCES `image` (`id`) ON DELETE SET NULL ON UPDATE CASCADE;
