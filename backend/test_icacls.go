package main

import (
	"fmt"
	"os"
	"os/exec"
	"time"
)

func main() {
	path := os.Getenv("SystemRoot") + `\System32\icacls.exe`

	start := time.Now()

	cmd := exec.Command(
		path,
		`.\deploy.attempt4\secrets\ea\ea.key`,
		"/inheritance:r",
		"/grant:r",
		`LAPTOP-LNT22TTG\HP:F`,
		"/Q",
	)

	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	fmt.Println("Starting icacls...")
	err := cmd.Run()

	fmt.Println("Finished in:", time.Since(start))
	fmt.Println("Error:", err)
}
