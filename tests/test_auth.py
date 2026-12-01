
import pytest

from security.auth import (
    authenticate_user,
    create_initial_admin,
    get_user,
    list_users,
    register_user,
    set_user_active,
    update_user_role,
)


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "test_auth.db"


def test_register_user(db_path):
    user = register_user("student1", "StrongPassword123!", db_path)

    assert user["username"] == "student1"
    assert user["role"] == "USER"
    assert user["is_active"] is True


def test_registration_cannot_choose_admin(db_path):
    user = register_user("student2", "StrongPassword123!", db_path)

    assert user["role"] == "USER"


def test_duplicate_username_rejected(db_path):
    register_user("student1", "StrongPassword123!", db_path)

    with pytest.raises(ValueError):
        register_user("STUDENT1", "AnotherPassword123!", db_path)


def test_short_password_rejected(db_path):
    with pytest.raises(ValueError):
        register_user("student1", "short", db_path)


def test_successful_login(db_path):
    register_user("student1", "StrongPassword123!", db_path)

    user = authenticate_user(
        "student1",
        "StrongPassword123!",
        db_path,
    )

    assert user is not None
    assert user["username"] == "student1"


def test_wrong_password_rejected(db_path):
    register_user("student1", "StrongPassword123!", db_path)

    assert authenticate_user(
        "student1",
        "WrongPassword123!",
        db_path,
    ) is None


def test_unknown_user_login_rejected(db_path):
    assert authenticate_user(
        "unknown",
        "StrongPassword123!",
        db_path,
    ) is None


def test_password_hash_not_returned(db_path):
    register_user("student1", "StrongPassword123!", db_path)

    user = get_user("student1", db_path)

    assert "password_hash" not in user
    assert "salt" not in user


def test_create_initial_admin(db_path):
    admin = create_initial_admin(
        "mainadmin",
        "AdminPassword123!",
        db_path,
    )

    assert admin["role"] == "ADMIN"


def test_second_initial_admin_rejected(db_path):
    create_initial_admin(
        "mainadmin",
        "AdminPassword123!",
        db_path,
    )

    with pytest.raises(ValueError):
        create_initial_admin(
            "anotheradmin",
            "AnotherPassword123!",
            db_path,
        )


def test_non_admin_cannot_change_roles(db_path):
    register_user("student1", "StrongPassword123!", db_path)
    register_user("student2", "StrongPassword123!", db_path)

    with pytest.raises(PermissionError):
        update_user_role(
            "student1",
            "student2",
            "ADMIN",
            db_path,
        )


def test_admin_can_change_role(db_path):
    create_initial_admin(
        "mainadmin",
        "AdminPassword123!",
        db_path,
    )
    register_user("student1", "StrongPassword123!", db_path)

    updated = update_user_role(
        "mainadmin",
        "student1",
        "AUDITOR",
        db_path,
    )

    assert updated["role"] == "AUDITOR"


def test_invalid_role_rejected(db_path):
    create_initial_admin(
        "mainadmin",
        "AdminPassword123!",
        db_path,
    )
    register_user("student1", "StrongPassword123!", db_path)

    with pytest.raises(ValueError):
        update_user_role(
            "mainadmin",
            "student1",
            "SUPERADMIN",
            db_path,
        )


def test_only_admin_can_list_users(db_path):
    create_initial_admin(
        "mainadmin",
        "AdminPassword123!",
        db_path,
    )
    register_user("student1", "StrongPassword123!", db_path)

    users = list_users("mainadmin", db_path)

    assert len(users) == 2

    with pytest.raises(PermissionError):
        list_users("student1", db_path)


def test_disabled_user_cannot_login(db_path):
    create_initial_admin(
        "mainadmin",
        "AdminPassword123!",
        db_path,
    )
    register_user("student1", "StrongPassword123!", db_path)

    set_user_active("mainadmin", "student1", False, db_path)

    assert authenticate_user(
        "student1",
        "StrongPassword123!",
        db_path,
    ) is None


def test_last_admin_cannot_be_demoted(db_path):
    create_initial_admin(
        "mainadmin",
        "AdminPassword123!",
        db_path,
    )

    with pytest.raises(ValueError):
        update_user_role(
            "mainadmin",
            "mainadmin",
            "USER",
            db_path,
        )


def test_last_admin_cannot_be_deactivated(db_path):
    create_initial_admin(
        "mainadmin",
        "AdminPassword123!",
        db_path,
    )

    with pytest.raises(ValueError):
        set_user_active(
            "mainadmin",
            "mainadmin",
            False,
            db_path,
        )
