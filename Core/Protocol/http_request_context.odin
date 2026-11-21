package Protocol 

import "core:mem"
import "core:time"
import "../Protocol"

HttpContext :: struct {
    allocator: mem.Allocator,
	id: string,
	timestamp: time.Time,
	request: Protocol.HttpRequest,
	response: Protocol.HttpResponse,
}
