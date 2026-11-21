package Protocol

HttpResponseLine :: struct {
    version : HttpVersion,
    statusCode : HttpStatusCode
}

HttpResponse :: struct {
    status : HttpResponseLine,
    headers : map[string] string,
    body : []u8
}