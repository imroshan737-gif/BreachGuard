from app.scanner.firebase import classify_firebase, extract_firebase_hosts


def test_open_database_with_keys():
    assert classify_firebase(200, '{"users": true, "posts": true}') == (True, 2)


def test_permission_denied_is_not_open():
    assert classify_firebase(401, '{"error": "Permission denied"}') == (False, 0)


def test_only_real_firebase_hosts_are_extracted():
    text = (
        'databaseURL: "https://myapp-default-rtdb.firebaseio.com", '
        'x = "https://evil.com/.firebaseio.com", '
        'y = "https://a.firebaseio.com.evil.com"'
    )
    assert extract_firebase_hosts(text) == {"myapp-default-rtdb.firebaseio.com"}