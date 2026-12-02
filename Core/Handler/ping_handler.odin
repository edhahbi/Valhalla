package Handler

import "../Protocol"

PING_METADATA: [2]u8 = {'{', '}'}

ping_handler :: proc(ctx: ^Protocol.ValhallaMessageContext) {
    ctx.resp.header = Protocol.ValhallaHeader{
        magic = Protocol.MAGIC,
        version = Protocol.VERSION,
        flags = 0,
        type = .PONG,
        request_id = ctx.req.header.request_id,
        metadata_length = 2,
        payload_length = 0,
    }
    ctx.resp.metadata = PING_METADATA[:]
    ctx.resp.payload = nil
}