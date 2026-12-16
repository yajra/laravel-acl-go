// This throwaway local application signs in as a seeded user without a password.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	"example.com/acl-demo/bootstrap"
)

func main() {
	port := flag.Int("port", 18352, "local HTTP port")
	flag.Parse()
	if err := serve(fmt.Sprintf("127.0.0.1:%d", *port)); err != nil {
		log.Fatal(err)
	}
}

func serve(address string) error {
	app, err := bootstrap.New("http://" + address)
	if err != nil {
		return err
	}
	defer app.Close()
	return app.Serve(context.Background(), address)
}
