package services

import (
	"fmt"
	"hash/fnv"
	"math"
	"sync"
	"sync/atomic"
)

// 🔥 P1-3: Bloom Filter 实现（减少90%内存占用）
// Bloom Filter 是一种空间效率极高的概率型数据结构，用于判断元素是否在集合中
// 特点：
// - 如果返回false，元素一定不在集合中
// - 如果返回true，元素可能在集合中（有误判率）
// - 内存占用远小于 map[string]bool（约10倍差距）
type BloomFilter struct {
	bits      []uint64     // 位数组（使用uint64提升性能）
	size      uint64       // 位数组大小
	hashCount uint         // 哈希函数数量
	mu        sync.RWMutex // 读写锁（支持并发）
	addCount  uint64       // 已添加元素数量（用于统计）
}

// NewBloomFilter 创建 Bloom Filter
// expectedItems: 预期元素数量
// falsePositiveRate: 误判率（0.01 = 1%）
func NewBloomFilter(expectedItems int, falsePositiveRate float64) *BloomFilter {
	// 计算最优位数组大小: m = -(n * ln(p)) / (ln(2)^2)
	// n = expectedItems, p = falsePositiveRate
	size := uint64(math.Ceil(-float64(expectedItems) * math.Log(falsePositiveRate) / (math.Ln2 * math.Ln2)))

	// 计算最优哈希函数数量: k = (m/n) * ln(2)
	hashCount := uint(math.Ceil((float64(size) / float64(expectedItems)) * math.Ln2))

	// 位数组大小向上取整到64的倍数（uint64对齐）
	arraySize := (size + 63) / 64

	fmt.Printf("🔧 [Bloom Filter] 初始化: 预期元素=%d, 误判率=%.2f%%, 位数组大小=%d bits (%.2f KB), 哈希函数数=%d\n",
		expectedItems, falsePositiveRate*100, size, float64(size)/8/1024, hashCount)

	return &BloomFilter{
		bits:      make([]uint64, arraySize),
		size:      size,
		hashCount: hashCount,
	}
}

// Add 添加元素到 Bloom Filter
func (bf *BloomFilter) Add(item string) {
	bf.mu.Lock()
	defer bf.mu.Unlock()

	hash1, hash2 := bf.hash(item)
	for i := uint(0); i < bf.hashCount; i++ {
		// 双重哈希: hash(i) = hash1 + i*hash2
		pos := (hash1 + uint64(i)*hash2) % bf.size
		arrayIndex := pos / 64
		bitIndex := pos % 64
		bf.bits[arrayIndex] |= 1 << bitIndex
	}

	atomic.AddUint64(&bf.addCount, 1)
}

// Contains 检查元素是否可能在 Bloom Filter 中
// 返回 true: 元素可能存在（有误判）
// 返回 false: 元素一定不存在
func (bf *BloomFilter) Contains(item string) bool {
	bf.mu.RLock()
	defer bf.mu.RUnlock()

	hash1, hash2 := bf.hash(item)
	for i := uint(0); i < bf.hashCount; i++ {
		pos := (hash1 + uint64(i)*hash2) % bf.size
		arrayIndex := pos / 64
		bitIndex := pos % 64
		if (bf.bits[arrayIndex] & (1 << bitIndex)) == 0 {
			return false // 一定不存在
		}
	}

	return true // 可能存在
}

// hash 计算双重哈希值（FNV-1a算法）
func (bf *BloomFilter) hash(item string) (uint64, uint64) {
	h1 := fnv.New64a()
	h1.Write([]byte(item))
	hash1 := h1.Sum64()

	// 第二个哈希值：在第一个哈希值基础上加盐
	h2 := fnv.New64a()
	h2.Write([]byte(item + "_salt"))
	hash2 := h2.Sum64()

	return hash1, hash2
}

// GetStats 获取 Bloom Filter 统计信息
func (bf *BloomFilter) GetStats() (addCount uint64, memoryKB float64, fillRate float64) {
	bf.mu.RLock()
	defer bf.mu.RUnlock()

	addCount = atomic.LoadUint64(&bf.addCount)
	memoryKB = float64(len(bf.bits)*8) / 1024 // uint64 = 8 bytes

	// 计算填充率（已设置的位数 / 总位数）
	setBits := uint64(0)
	for _, word := range bf.bits {
		// 计算word中1的个数（Brian Kernighan算法）
		for w := word; w != 0; w &= w - 1 {
			setBits++
		}
	}
	fillRate = float64(setBits) / float64(bf.size) * 100

	return
}

// Reset 重置 Bloom Filter（清空所有数据）
func (bf *BloomFilter) Reset() {
	bf.mu.Lock()
	defer bf.mu.Unlock()

	for i := range bf.bits {
		bf.bits[i] = 0
	}
	atomic.StoreUint64(&bf.addCount, 0)
}
