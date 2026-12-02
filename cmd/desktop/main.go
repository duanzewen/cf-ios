package main

import (
	"cfandroid/core"
	"flag"
	"log"
)

func main() {
	dir := flag.String("data-dir", "data", "数据目录")
	flag.Parse()
	if err := core.Desktop(*dir); err != nil {
		log.Fatal(err)
	}
}
