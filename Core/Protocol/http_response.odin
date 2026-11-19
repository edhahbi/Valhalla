package Protocol

HttpResponseLine :: struct {
    version : HttpVersion,
    statusCode : HttpStatusCode
}

HttpResponse :: struct($T : typeid) {
    status : HttpResultLine,
    headers : map[HttpResponseHeader] string,
    body : T
}

