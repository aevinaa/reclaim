# Chaos scenarios

Safe operator scenarios are exposed through `/api/actions`: peer offline/restore, replay, workload tamper, rogue peer quarantine, privilege escalation, IAM compromise, epoch burn, and reset. Protocol and E2E tests assert replay rejection, fixed quorum, attestation failure, and revocation. Compose process-kill experiments can additionally use `docker compose stop peer-5` and `docker compose start peer-5`.
