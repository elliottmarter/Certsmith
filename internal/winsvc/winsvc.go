// Package winsvc integrates Certsmith with the Windows Service Control Manager.
package winsvc

// Name is the Windows service name.
const Name = "Certsmith"

// DisplayName is shown in services.msc.
const DisplayName = "Certsmith certificate renewal"

// Description is shown in services.msc.
const Description = "Requests and automatically renews TLS certificates over ACME and deploys them to IIS, RDS and other services."
