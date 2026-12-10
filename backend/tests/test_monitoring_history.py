import app.automation_service as service


def test_uptime_history_and_outage_recovery(tmp_path, monkeypatch):
    monkeypatch.setattr(service, '_DB', str(tmp_path / 'monitor.sqlite3'))
    service.init_db()
    job = {'id': 'job-test', 'hostname': 'example.com'}
    down = {'available': False, 'status_code': None, 'latency_ms': None,
            'tls_days_left': None, 'dns_fingerprint': 'dns-a',
            'error_type': 'TimeoutError', 'protocol': None}
    up = {'available': True, 'status_code': 200, 'latency_ms': 120,
          'tls_days_left': 30, 'dns_fingerprint': 'dns-b',
          'error_type': None, 'protocol': 'https'}
    service._record_uptime(job, down)
    service._record_uptime(job, up)
    history = service.uptime_history(job['id'])
    incidents = service.list_incidents(job['id'])
    assert len(history) == 2
    assert history[0]['available'] == 1
    availability = [i for i in incidents if i['kind'] == 'availability']
    assert len(availability) == 1
    assert availability[0]['resolved_at'] is not None
    assert any(i['kind'] == 'dns_change' for i in incidents)


def test_tls_expiry_incident_created_once_and_resolved(tmp_path, monkeypatch):
    monkeypatch.setattr(service, '_DB', str(tmp_path / 'tls.sqlite3'))
    service.init_db()
    job = {'id': 'tls-job', 'hostname': 'example.com'}
    probe = {'available': True, 'status_code': 200, 'latency_ms': 50,
             'tls_days_left': 5, 'dns_fingerprint': 'dns-a', 'error_type': None}
    service._record_uptime(job, probe)
    service._record_uptime(job, probe)
    assert len([x for x in service.list_incidents(job['id']) if x['kind'] == 'tls_expiry']) == 1
    recovered = {**probe, 'tls_days_left': 45}
    service._record_uptime(job, recovered)
    tls = [x for x in service.list_incidents(job['id']) if x['kind'] == 'tls_expiry']
    assert tls[0]['resolved_at'] is not None


def test_monitor_job_has_independent_uptime_cadence(tmp_path, monkeypatch):
    monkeypatch.setattr(service, '_DB', str(tmp_path / 'cadence.sqlite3'))
    monkeypatch.setattr(service, '_ALLOWED', ('example.com',))
    service.init_db()
    job = service.create_job('example.com', 'baseline', 24, False, 3)
    stored = service.get_job(job['id'])
    assert stored['interval_hours'] == 24
    assert stored['uptime_interval_minutes'] == 3
    assert stored['next_uptime_run'] > 0


def test_legacy_441_database_migrates_monitoring_columns(tmp_path, monkeypatch):
    import sqlite3
    db = tmp_path / 'legacy.sqlite3'
    with sqlite3.connect(db) as con:
        con.execute('''CREATE TABLE jobs (
            id TEXT PRIMARY KEY, hostname TEXT NOT NULL, scope TEXT NOT NULL,
            interval_hours INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL, next_run REAL NOT NULL, last_run TEXT,
            last_status TEXT, last_fingerprint TEXT)''')
    monkeypatch.setattr(service, '_DB', str(db))
    service.init_db()
    with sqlite3.connect(db) as con:
        cols = {r[1] for r in con.execute('PRAGMA table_info(jobs)')}
    assert {'uptime_interval_minutes', 'next_uptime_run'} <= cols
