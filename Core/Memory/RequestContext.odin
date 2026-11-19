package Memory 

import "core:time"
import "core:mem"
import "../Protocol"

HttpRequestContext :: struct {
    allocator : mem.Allocator,
    id : string,
    timestamp : time.Time,
    request: ^Protocol.HttpRequest,
    response: ^Protocol.HttpResponse
}