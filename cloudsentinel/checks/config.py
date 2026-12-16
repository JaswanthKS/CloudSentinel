"""Inspect customer-managed AWS Config recording in one region."""
from cloudsentinel.checks.common import AWS_ERRORS, check, error_code


def scan_config(client, report, region):
    try:
        status = client.describe_configuration_recorder_status()
    except AWS_ERRORS as exc:
        report.add_error("config", "DescribeConfigurationRecorderStatus", error_code(exc))
    else:
        recorders = [r for r in status.get("ConfigurationRecordersStatus", [])
                     if not r.get("servicePrincipal")]
        check(report, "CONFIG_RECORDING", region, region,
              any(r.get("recording") for r in recorders),
              "AWS Config customer-managed recording", "MEDIUM",
              "Review regional coverage and enable a customer-managed recorder if required.",
              recorder_count=len(recorders))
        for recorder in recorders:
            state = recorder.get("lastStatus")
            if state in {"Success", "Failure"}:
                check(report, "CONFIG_RECORDER_STATUS", recorder["name"], region,
                      state == "Success", "AWS Config last recorder status", "MEDIUM",
                      "Inspect recorder errors and verify the recorder role and delivery destination.",
                      last_status=state)
    try:
        channels = client.describe_delivery_channels().get("DeliveryChannels", [])
    except AWS_ERRORS as exc:
        report.add_error("config", "DescribeDeliveryChannels", error_code(exc))
    else:
        check(report, "CONFIG_DELIVERY_CHANNEL", region, region, bool(channels),
              "AWS Config delivery channel presence", "LOW",
              "Review the delivery destination for configuration history and snapshots.",
              channel_count=len(channels))
