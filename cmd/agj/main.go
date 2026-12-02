package main

import (
	"os"

	"agj/internal/app"
)

func main() { os.Exit(app.Run(os.Args[1:])) }
