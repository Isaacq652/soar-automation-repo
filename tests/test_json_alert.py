from soar_pipeline.alerts.json_alert import Alert

def test_alert_to_dict_has_required_fields():
    a = Alert(
        source="unit",
        category="test",
        severity="medium",
        title="t",
        description="d",
        asset={"ip":"1.1.1.1"},
    )
    d = a.to_dict()
    assert "event_id" in d
    assert "timestamp" in d
    assert d["source"] == "unit"
    assert d["asset"]["ip"] == "1.1.1.1"
