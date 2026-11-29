// An independent diagnostic bridge for the idle-interrupt fixture.
package main

/*
extern int pouf_cgo_inject(void);
*/
import "C"
import "time"

//export PoufIdleCGOInject
func PoufIdleCGOInject() C.int {
	time.Sleep(10 * time.Millisecond)
	return C.pouf_cgo_inject()
}

func main() {}
