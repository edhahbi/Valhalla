package Handler

import "../Protocol"

ping_handler :: proc(ctx: ^Protocol.ValhallaMessageContext) {
    ctx.resp.header = Protocol.ValhallaHeader{
        magic = Protocol.MAGIC,
        version = Protocol.VERSION,
        type = .PONG,
        payload_length = 0,
    }
    ctx.resp.payload = {}
}