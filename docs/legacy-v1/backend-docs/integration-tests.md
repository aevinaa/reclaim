# Integration coverage

The executable integration suite lives beside the coordinator in `phoenix/coordinator/server_test.go` so it can assert internal state-machine invariants while exercising all HTTP boundaries with five independent peer servers. Run it with `go test ./phoenix/coordinator -run TestFivePeerRecoveryAndCredential`.
