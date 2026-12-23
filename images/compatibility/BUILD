load("//images:img.bzl", "image_outputs")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

# Loading the pulled manifest directly preserves its complete configuration.
alias(
    name = "mariadb",
    actual = select({
        "@platforms//cpu:aarch64": "@test_mariadb_arm64",
        "@platforms//cpu:x86_64": "@test_mariadb_amd64",
    }),
    tags = ["manual"],
)

image_outputs(
    name = "mariadb",
    image = ":mariadb",
    image_name = "compatibility/mariadb/mariadb",
)

alias(
    name = "postgresql",
    actual = select({
        "@platforms//cpu:aarch64": "@test_postgresql_arm64",
        "@platforms//cpu:x86_64": "@test_postgresql_amd64",
    }),
    tags = ["manual"],
)

image_outputs(
    name = "postgresql",
    image = ":postgresql",
    image_name = "compatibility/postgresql/postgresql",
)

image_outputs(
    name = "gitea",
    image = select({
        "@platforms//cpu:aarch64": "@test_compatibility_gitea_arm64",
        "@platforms//cpu:x86_64": "@test_compatibility_gitea_amd64",
    }),
    image_name = "compatibility/gitea/gitea",
)

image_outputs(
    name = "gitea_postgres",
    image = select({
        "@platforms//cpu:aarch64": "@test_compatibility_gitea_postgres_arm64",
        "@platforms//cpu:x86_64": "@test_compatibility_gitea_postgres_amd64",
    }),
    image_name = "compatibility/gitea/postgres",
)

image_outputs(
    name = "kafka",
    image = select({
        "@platforms//cpu:aarch64": "@test_compatibility_kafka_arm64",
        "@platforms//cpu:x86_64": "@test_compatibility_kafka_amd64",
    }),
    image_name = "compatibility/kafka/kafka",
)

image_outputs(
    name = "keycloak",
    image = select({
        "@platforms//cpu:aarch64": "@test_compatibility_keycloak_arm64",
        "@platforms//cpu:x86_64": "@test_compatibility_keycloak_amd64",
    }),
    image_name = "compatibility/keycloak/keycloak",
)

image_outputs(
    name = "mosquitto",
    image = select({
        "@platforms//cpu:aarch64": "@test_compatibility_mosquitto_arm64",
        "@platforms//cpu:x86_64": "@test_compatibility_mosquitto_amd64",
    }),
    image_name = "compatibility/mosquitto/mosquitto",
)

image_outputs(
    name = "nextcloud_mariadb",
    image = ":mariadb",
    image_name = "compatibility/nextcloud/mariadb",
)

image_outputs(
    name = "nextcloud",
    image = select({
        "@platforms//cpu:aarch64": "@test_compatibility_nextcloud_arm64",
        "@platforms//cpu:x86_64": "@test_compatibility_nextcloud_amd64",
    }),
    image_name = "compatibility/nextcloud/nextcloud",
)

image_outputs(
    name = "rabbitmq",
    image = select({
        "@platforms//cpu:aarch64": "@test_compatibility_rabbitmq_arm64",
        "@platforms//cpu:x86_64": "@test_compatibility_rabbitmq_amd64",
    }),
    image_name = "compatibility/rabbitmq/rabbitmq",
)

image_outputs(
    name = "redis",
    image = select({
        "@platforms//cpu:aarch64": "@test_compatibility_redis_arm64",
        "@platforms//cpu:x86_64": "@test_compatibility_redis_amd64",
    }),
    image_name = "compatibility/redis/redis",
)

image_outputs(
    name = "valkey",
    image = select({
        "@platforms//cpu:aarch64": "@test_compatibility_valkey_arm64",
        "@platforms//cpu:x86_64": "@test_compatibility_valkey_amd64",
    }),
    image_name = "compatibility/valkey/valkey",
)

image_outputs(
    name = "wordpress_mysql",
    image = select({
        "@platforms//cpu:aarch64": "@test_compatibility_wordpress_mysql_arm64",
        "@platforms//cpu:x86_64": "@test_compatibility_wordpress_mysql_amd64",
    }),
    image_name = "compatibility/wordpress/mysql",
)

image_outputs(
    name = "wordpress",
    image = select({
        "@platforms//cpu:aarch64": "@test_compatibility_wordpress_arm64",
        "@platforms//cpu:x86_64": "@test_compatibility_wordpress_amd64",
    }),
    image_name = "compatibility/wordpress/wordpress",
)
