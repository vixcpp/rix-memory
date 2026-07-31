/**
 *
 *  @file DbStoreTests.cpp
 *  @author Gaspard Kirira
 *
 *  Copyright 2026, Gaspard Kirira.
 *  All rights reserved.
 *  https://github.com/rixcpp/auth
 *
 *  Use of this source code is governed by a MIT license
 *  that can be found in the License file.
 *
 *  Rix
 *
 */

#include <rix/auth/AuthError.hpp>
#include <rix/auth/stores/DbSessionStore.hpp>
#include <rix/auth/stores/DbUserStore.hpp>

#include <vix/db/Database.hpp>

#include <gtest/gtest.h>

#include <string>
#include <utility>

namespace
{
  using rixlib::auth::AuthErrorCode;
  using rixlib::auth::DbSessionStore;
  using rixlib::auth::DbUserStore;
  using rixlib::auth::Session;
  using rixlib::auth::User;

  [[nodiscard]] User make_user(
      std::string id = "user_1",
      std::string email = "ada@example.com")
  {
    return User{
        std::move(id),
        std::move(email),
        "encoded-password-hash",
        1000};
  }

  [[nodiscard]] Session make_session(
      std::string id = "session_1",
      std::string user_id = "user_1")
  {
    return Session{
        std::move(id),
        std::move(user_id),
        1000,
        2000};
  }

  TEST(DbStoreTests, UserStoreNormalizesEmailOnCreateAndLookup)
  {
    auto database = vix::db::Database::sqlite(":memory:");
    DbUserStore store{database};

    ASSERT_TRUE(store.ready());

    ASSERT_TRUE(store.create(make_user("user_1", " User@Example.com ")).ok());

    const auto found = store.find_by_email("user@example.com");

    ASSERT_TRUE(found.ok());
    ASSERT_TRUE(found.value().has_value());
    EXPECT_EQ(found.value()->email(), "user@example.com");

    const auto exists = store.exists_by_email(" USER@example.com ");

    ASSERT_TRUE(exists.ok());
    EXPECT_TRUE(exists.value());
  }

  TEST(DbStoreTests, UserStoreMapsDuplicateEmailToUserAlreadyExists)
  {
    auto database = vix::db::Database::sqlite(":memory:");
    DbUserStore store{database};

    ASSERT_TRUE(store.create(make_user("user_1", "ada@example.com")).ok());

    const auto status = store.create(make_user("user_2", "ada@example.com"));

    ASSERT_TRUE(status.failed());
    EXPECT_EQ(status.error().code(), AuthErrorCode::UserAlreadyExists);
  }

  TEST(DbStoreTests, UserStoreMapsDuplicateIdToUserAlreadyExists)
  {
    auto database = vix::db::Database::sqlite(":memory:");
    DbUserStore store{database};

    ASSERT_TRUE(store.create(make_user("user_1", "ada@example.com")).ok());

    const auto status = store.create(make_user("user_1", "grace@example.com"));

    ASSERT_TRUE(status.failed());
    EXPECT_EQ(status.error().code(), AuthErrorCode::UserAlreadyExists);
  }

  TEST(DbStoreTests, UserStoreMapsInsertUniqueCollisionToUserAlreadyExists)
  {
    auto database = vix::db::Database::sqlite(":memory:");
    database.exec(
        "CREATE TABLE rix_auth_users ("
        "id VARCHAR(128) NOT NULL PRIMARY KEY,"
        "email VARCHAR(320) NOT NULL UNIQUE,"
        "password_hash TEXT NOT NULL UNIQUE,"
        "email_verified INTEGER NOT NULL DEFAULT 0,"
        "active INTEGER NOT NULL DEFAULT 1,"
        "created_at BIGINT NOT NULL,"
        "updated_at BIGINT NOT NULL"
        ")");

    DbUserStore store{database, false};

    ASSERT_TRUE(store.create(make_user("user_1", "ada@example.com")).ok());

    const auto status = store.create(make_user("user_2", "grace@example.com"));

    ASSERT_TRUE(status.failed());
    EXPECT_EQ(status.error().code(), AuthErrorCode::UserAlreadyExists);
  }

  TEST(DbStoreTests, CanDisableAutomaticSchemaCreation)
  {
    auto database = vix::db::Database::sqlite(":memory:");
    DbUserStore store{database, false};

    EXPECT_TRUE(store.ready());

    const auto status = store.create(make_user());

    ASSERT_TRUE(status.failed());
    EXPECT_EQ(status.error().code(), AuthErrorCode::StoreError);
  }

  TEST(DbStoreTests, UserStoreExposesSchemaCreationFailure)
  {
    auto database = vix::db::Database::sqlite(":memory:");
    database.exec("PRAGMA query_only = ON");

    DbUserStore store{database};

    EXPECT_FALSE(store.ready());
    ASSERT_TRUE(store.schema_status().failed());
    EXPECT_EQ(store.schema_status().error().code(), AuthErrorCode::StoreError);

    const auto status = store.create(make_user());

    ASSERT_TRUE(status.failed());
    EXPECT_EQ(status.error().code(), AuthErrorCode::StoreError);
  }

  TEST(DbStoreTests, SessionStoreExposesSchemaCreationFailure)
  {
    auto database = vix::db::Database::sqlite(":memory:");
    database.exec("PRAGMA query_only = ON");

    DbSessionStore store{database};

    EXPECT_FALSE(store.ready());
    ASSERT_TRUE(store.schema_status().failed());
    EXPECT_EQ(store.schema_status().error().code(), AuthErrorCode::StoreError);

    const auto status = store.create(make_session());

    ASSERT_TRUE(status.failed());
    EXPECT_EQ(status.error().code(), AuthErrorCode::StoreError);
  }

  TEST(DbStoreTests, SessionStorePersistsRevokedSessions)
  {
    auto database = vix::db::Database::sqlite(":memory:");
    DbSessionStore store{database};

    ASSERT_TRUE(store.create(make_session()).ok());
    ASSERT_TRUE(store.revoke_by_id("session_1").ok());

    const auto found = store.find_by_id("session_1");

    ASSERT_TRUE(found.ok());
    ASSERT_TRUE(found.value().has_value());
    EXPECT_TRUE(found.value()->revoked());
  }
} // namespace
