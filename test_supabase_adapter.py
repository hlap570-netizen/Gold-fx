import unittest

from server import PostgresConnection


class FakeCursor:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        row, self.row = self.row, None
        return row


class FakeConnection:
    def __init__(self):
        self.statements = []

    def execute(self, query, parameters=()):
        self.statements.append((query, parameters))
        if query.endswith("RETURNING id"):
            return FakeCursor({"id": 17})
        return FakeCursor({"lock_acquired": None})


class PostgresAdapterTests(unittest.TestCase):
    def setUp(self):
        self.raw_connection = FakeConnection()
        self.connection = PostgresConnection(self.raw_connection)

    def test_insert_translates_placeholders_and_returns_generated_id(self):
        cursor = self.connection.execute(
            "INSERT INTO users(email) VALUES (?)",
            ("user@example.com",),
        )

        self.assertEqual(
            self.raw_connection.statements,
            [("INSERT INTO users(email) VALUES (%s) RETURNING id", ("user@example.com",))],
        )
        self.assertEqual(cursor.lastrowid, 17)

    def test_begin_immediate_serializes_postgres_writes(self):
        self.connection.execute("BEGIN IMMEDIATE")

        self.assertEqual(
            self.raw_connection.statements,
            [("SELECT pg_advisory_xact_lock(%s)", (7_340_021,))],
        )


if __name__ == "__main__":
    unittest.main()
