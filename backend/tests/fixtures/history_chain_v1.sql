-- Triage history fixture chain, format 1, written once by v0.1.
-- Do not regenerate or edit: every later release must verify these rows
-- exactly as stored (tests/test_history_chain.py).  Text that is not
-- printable ASCII is written as CAST(X'<UTF-8 hex>' AS TEXT), so this file
-- stays ASCII while the rows hold NUL, control characters, U+2028, emoji
-- and combining marks.
CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT);
INSERT INTO app_settings (key, value) VALUES ('history_chain_id', '5f0e1d2c3b4a69788796a5b4c3d2e1f0');
CREATE TABLE finding_history (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_address TEXT,
    action TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT,
    note TEXT,
    detail_json TEXT,
    hash_v INTEGER NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL
);
CREATE TRIGGER finding_history_no_update BEFORE UPDATE ON finding_history
    BEGIN SELECT RAISE(ABORT, 'finding_history is append-only'); END;
CREATE TRIGGER finding_history_no_delete BEFORE DELETE ON finding_history
    BEGIN SELECT RAISE(ABORT, 'finding_history is append-only'); END;
CREATE TRIGGER finding_history_no_replace BEFORE INSERT ON finding_history
    WHEN EXISTS (SELECT 1 FROM finding_history WHERE id = NEW.id)
    BEGIN SELECT RAISE(ABORT, 'finding_history is append-only'); END;
INSERT INTO finding_history (id, finding_id, at, actor, actor_address, action, from_status, to_status, note, detail_json, hash_v, prev_hash, row_hash) VALUES
    (1, 7, '2026-12-11T09:00:00.000000Z', 'bearer', '2001:db8::10', 'status', 'open', 'acknowledged', 'first look', NULL, 1, '405542153856ca4439ead107dc98dc770905891754b5f9e22e37c35f5be05492fa738c851d8cc889f0708718b80de2e3', '5329d0c069557cd7fcd69a635c0cff5510cd317990609046860fa69e45a9798de01f8e8dfe4900d008ea89cb3bbbda8c');
INSERT INTO finding_history (id, finding_id, at, actor, actor_address, action, from_status, to_status, note, detail_json, hash_v, prev_hash, row_hash) VALUES
    (2, 7, '2026-12-11T09:05:00.250000Z', 'basic', '192.0.2.7', 'note', 'acknowledged', 'acknowledged', CAST(X'436166c3a920227122205c200a0901207f20e280a820f09f98802065cc8120002f' AS TEXT), '{"previous_note":"first look"}', 1, '5329d0c069557cd7fcd69a635c0cff5510cd317990609046860fa69e45a9798de01f8e8dfe4900d008ea89cb3bbbda8c', 'dec039defec31f01894661cd87041687f1e86f9181be7bf4928b4b480aa88e0e59c938b4210becc32650eb4a0322003e');
INSERT INTO finding_history (id, finding_id, at, actor, actor_address, action, from_status, to_status, note, detail_json, hash_v, prev_hash, row_hash) VALUES
    (3, 7, '2026-12-11T09:10:00.000001Z', 'none', 'unknown', 'status', 'acknowledged', 'open', 'reopened: "quoted" \ back', CAST(X'7b2270726576696f75735f61636b6e6f776c65646765645f6174223a22323032362d31322d31312030393a30303a3030222c2270726576696f75735f6e6f7465223a22436166c3a9205c22715c22205c5c205c6e5c745c7530303031207f20e280a820f09f98802065cc81205c75303030302f227d' AS TEXT), 1, 'dec039defec31f01894661cd87041687f1e86f9181be7bf4928b4b480aa88e0e59c938b4210becc32650eb4a0322003e', '7e1fe831d3b227e4f61c7a076a8eba8d309a114de8bc9f58d73102d984c92d34392f971d77e9d7355a2695f4147f2a59');
INSERT INTO finding_history (id, finding_id, at, actor, actor_address, action, from_status, to_status, note, detail_json, hash_v, prev_hash, row_hash) VALUES
    (4, 9, '2026-12-11T10:00:00.000000Z', 'system:retention', NULL, 'evidence_released', 'resolved', 'resolved', NULL, '{"event_id":123456}', 1, '7e1fe831d3b227e4f61c7a076a8eba8d309a114de8bc9f58d73102d984c92d34392f971d77e9d7355a2695f4147f2a59', '7e3f99495b9dcb4236a4649087d081f2ada5a75f05c5da33364edcf97595f36d424ebbe58e8eabe2d610c258aa5c77c1');
INSERT INTO finding_history (id, finding_id, at, actor, actor_address, action, from_status, to_status, note, detail_json, hash_v, prev_hash, row_hash) VALUES
    (5, 9, '2026-12-11T10:30:00.000000Z', 'bearer', '198.51.100.20', 'deleted', 'resolved', NULL, NULL, CAST(X'7b22637265617465645f6174223a22323032362d31322d30312030383a30303a3030222c226576656e745f6964223a6e756c6c2c2265766964656e63655f636f756e74223a322c2265766964656e63655f696473223a5b3132333435362c3132333435375d2c2266696e64696e675f74797065223a227365637572697479222c227365766572697479223a2268696768222c22737461747573223a227265736f6c766564222c227469746c65223a224c6f676f6e2066726f6d20f09f98805c7474616220e280a920436166c3a9227d' AS TEXT), 1, '7e3f99495b9dcb4236a4649087d081f2ada5a75f05c5da33364edcf97595f36d424ebbe58e8eabe2d610c258aa5c77c1', '3c94b90affc182d57a427434eedbd97ac86dd95648564669e1f2f3d4bde9f49cc4ba1a92feca6b8b43e6db42efe2ae9f');
CREATE TABLE benign_rule_versions (
    id INTEGER PRIMARY KEY,
    rule_id INTEGER NOT NULL,
    version INTEGER NOT NULL,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_address TEXT,
    change TEXT NOT NULL,
    name TEXT,
    note TEXT,
    match_json TEXT,
    scope TEXT,
    computer TEXT,
    mode TEXT,
    shadow_until TEXT,
    expires_at TEXT,
    enabled INTEGER,
    hash_v INTEGER NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL
);
CREATE TRIGGER benign_rule_versions_no_update BEFORE UPDATE ON benign_rule_versions
    BEGIN SELECT RAISE(ABORT, 'benign_rule_versions is append-only'); END;
CREATE TRIGGER benign_rule_versions_no_delete BEFORE DELETE ON benign_rule_versions
    BEGIN SELECT RAISE(ABORT, 'benign_rule_versions is append-only'); END;
CREATE TRIGGER benign_rule_versions_no_replace BEFORE INSERT ON benign_rule_versions
    WHEN EXISTS (SELECT 1 FROM benign_rule_versions WHERE id = NEW.id)
    BEGIN SELECT RAISE(ABORT, 'benign_rule_versions is append-only'); END;
INSERT INTO benign_rule_versions (id, rule_id, version, at, actor, actor_address, change, name, note, match_json, scope, computer, mode, shadow_until, expires_at, enabled, hash_v, prev_hash, row_hash) VALUES
    (1, 3, 1, '2026-12-11T08:00:00.000000Z', 'system:migration', NULL, 'baseline', 'Updater', 'vendor updater, reviewed', '{"image_path":"C:\\Program Files\\Vendor\\**\\upd.exe"}', 'computer', 'PC-1', 'shadow', '2026-12-18T08:00:00Z', '2027-01-10T08:00:00Z', 1, 1, '417daf2f0bcf7ac8e212cf3ac09d5698d5b739becd8b9c714a8890a6e4824c91b1a650cdf3b4b4ba043ed2656c367f0e', '3f7d7651bf54083fc1a27f21b3c8d7a9725683a5eaf453bbd763fd6c3a9cb36304ec05b7cf343188c1ee6fa5218a3cbe');
INSERT INTO benign_rule_versions (id, rule_id, version, at, actor, actor_address, change, name, note, match_json, scope, computer, mode, shadow_until, expires_at, enabled, hash_v, prev_hash, row_hash) VALUES
    (2, 3, 2, '2026-12-11T11:00:00.000000Z', 'bearer', '2001:db8::10', 'match', 'Updater', CAST(X'76656e646f722075706461746572e280a87365636f6e64206c696e65' AS TEXT), '{"channel":"Security","event_id":4688}', 'computer', 'PC-1', 'shadow', '2026-12-18T08:00:00Z', '2027-01-10T08:00:00Z', 1, 1, '3f7d7651bf54083fc1a27f21b3c8d7a9725683a5eaf453bbd763fd6c3a9cb36304ec05b7cf343188c1ee6fa5218a3cbe', 'd01815d9eab76ce7ea19718cfb0b236f66d095b68474d91d28633e13dbab232339e1e4673d158d5eedd7fd9176f07690');
INSERT INTO benign_rule_versions (id, rule_id, version, at, actor, actor_address, change, name, note, match_json, scope, computer, mode, shadow_until, expires_at, enabled, hash_v, prev_hash, row_hash) VALUES
    (3, 3, 2, '2026-12-11T12:00:00.000000Z', 'unknown', NULL, 'deleted', 'Updater', CAST(X'76656e646f722075706461746572e280a87365636f6e64206c696e65' AS TEXT), '{"channel":"Security","event_id":4688}', 'computer', 'PC-1', 'tag', NULL, NULL, 0, 1, 'd01815d9eab76ce7ea19718cfb0b236f66d095b68474d91d28633e13dbab232339e1e4673d158d5eedd7fd9176f07690', '45a96a6952a4c5f552e78d5379e15b98cc28dbaad17356f0ea0bdcc6c4a00c59081f929b54235f00ae0b6973bf198c01');
