package Tests

import "../Core/Memory"

import "core:testing"

@(test)
test_buffer_pool_create_initializes_all_buffers_free :: proc(t: ^testing.T) {
	pool := Memory.buffer_pool_create()
	defer Memory.buffer_pool_destroy(&pool)

	testing.expect_value(t, pool.free_count, Memory.BUFFER_COUNT)
	testing.expect_value(t, len(pool.bfs), Memory.BUFFER_COUNT)
	testing.expect_value(t, len(pool.free_ids), Memory.BUFFER_COUNT)

	for is_free in pool.free_ids {
		testing.expect_value(t, is_free, true)
	}

	for buffer in pool.bfs {
		testing.expect_value(t, len(buffer), Memory.BUFFER_SIZE)
	}
}

@(test)
test_buffer_pool_acquire_releases_and_reuses_id :: proc(t: ^testing.T) {
	pool := Memory.buffer_pool_create()
	defer Memory.buffer_pool_destroy(&pool)

	buffer, err := Memory.buffer_pool_acquire(&pool)
	testing.expect_value(t, err, Memory.BufferPoolError.None)
	buffer_id : u32
	switch id in buffer.id {
	case nil:
		testing.expect(t, false)
	case u32:
		buffer_id = id
	}
	testing.expect_value(t, buffer_id, u32(0))
	testing.expect_value(t, pool.free_count, Memory.BUFFER_COUNT - 1)
	testing.expect_value(t, pool.free_ids[buffer_id], false)

	pool.bfs[buffer_id][0] = 42
	Memory.buffer_pool_release(&pool, buffer_id)
	testing.expect_value(t, pool.free_count, Memory.BUFFER_COUNT)
	testing.expect_value(t, buffer_id, u32(0))
	testing.expect_value(t, pool.free_ids[buffer_id], true)
	testing.expect_value(t, pool.bfs[buffer_id][0], u8(0))

	reacquired, acquire_err := Memory.buffer_pool_acquire(&pool)
	testing.expect_value(t, acquire_err, Memory.BufferPoolError.None)
	reacquired_id : u32
	switch id in reacquired.id {
	case nil:
		testing.expect(t, false)
	case u32:
		reacquired_id = id
	}
	testing.expect_value(t, reacquired_id, buffer_id)
}

@(test)
test_buffer_pool_reports_full :: proc(t: ^testing.T) {
	pool := Memory.buffer_pool_create()
	defer Memory.buffer_pool_destroy(&pool)

	for _ in 0..<Memory.BUFFER_COUNT {
		_, err := Memory.buffer_pool_acquire(&pool)
		testing.expect_value(t, err, Memory.BufferPoolError.None)
	}

	testing.expect_value(t, pool.free_count, 0)

	_, err := Memory.buffer_pool_acquire(&pool)
	testing.expect_value(t, err, Memory.BufferPoolError.FullBufferPool)
}

@(test)
test_buffer_pool_double_release_is_idempotent :: proc(t: ^testing.T) {
	pool := Memory.buffer_pool_create()
	defer Memory.buffer_pool_destroy(&pool)

	buffer, err := Memory.buffer_pool_acquire(&pool)
	testing.expect_value(t, err, Memory.BufferPoolError.None)

	Memory.buffer_pool_release(&pool, buffer.id)
	Memory.buffer_pool_release(&pool, buffer.id)
	testing.expect_value(t, pool.free_count, Memory.BUFFER_COUNT)
}