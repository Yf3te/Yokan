package icp

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"strings"
)

// colorKey 量化颜色键
type colorKey struct{ r, g, b int }

// colorFreq 颜色频率
type colorFreq struct {
	ck    colorKey
	count int
}

// matchSliderOffset 在大图上找滑块缺口，返回 x 偏移量
// 对齐 ICP_Query-main/beian/slider.go 的纯Go实现
func matchSliderOffset(smallImageB64, bigImageB64 string) (bool, int) {
	bigData, err := base64.StdEncoding.DecodeString(bigImageB64)
	if err != nil {
		fmt.Printf("⚠️ 解码大图base64失败: %v\n", err)
		return false, 0
	}
	smallData, err := base64.StdEncoding.DecodeString(smallImageB64)
	if err != nil {
		fmt.Printf("⚠️ 解码小图base64失败: %v\n", err)
		return false, 0
	}

	bigImg, _, err := image.Decode(bytes.NewReader(bigData))
	if err != nil {
		fmt.Printf("⚠️ 解码大图失败: %v\n", err)
		return false, 0
	}
	smallImg, _, err := image.Decode(bytes.NewReader(smallData))
	if err != nil {
		fmt.Printf("⚠️ 解码小图失败: %v\n", err)
		return false, 0
	}

	sw := smallImg.Bounds().Dx()
	sh := smallImg.Bounds().Dy()
	bw := bigImg.Bounds().Dx()
	bh := bigImg.Bounds().Dy()

	// 将大图缩小到一半进行处理
	halfW := bw / 2
	halfH := bh / 2
	minSide := int(float64(minInt(sw, sh)) * 0.5 * 0.5)
	if minSide < 3 {
		minSide = 3
	}

	// 量化颜色并计算颜色频率
	colorCount := make(map[colorKey]int)
	colorGrid := make([][]colorKey, halfH)

	for y := 0; y < halfH; y++ {
		colorGrid[y] = make([]colorKey, halfW)
		for x := 0; x < halfW; x++ {
			origX := x * 2
			origY := y * 2
			if origX >= bw || origY >= bh {
				continue
			}
			r, g, b, _ := bigImg.At(origX, origY).RGBA()
			ck := colorKey{
				r: (int(r>>8) / 4) * 4,
				g: (int(g>>8) / 4) * 4,
				b: (int(b>>8) / 4) * 4,
			}
			colorGrid[y][x] = ck
			colorCount[ck]++
		}
	}

	// 找出出现次数最多的5个颜色
	topColors := getTopN(colorCount, 5)

	bestArea := 0
	bestX := 0

	for _, cf := range topColors {
		targetColor := cf.ck

		// 构建列连续计数
		colRun := make([][]int, halfH)
		for y := 0; y < halfH; y++ {
			colRun[y] = make([]int, halfW)
			for x := 0; x < halfW; x++ {
				if colorGrid[y][x] == targetColor {
					if y == 0 {
						colRun[y][x] = 1
					} else {
						colRun[y][x] = colRun[y-1][x] + 1
					}
				}
			}
		}

		// 搜索符合条件的矩形区域
		for y := minSide; y < halfH; y++ {
			for x := 0; x < halfW; x++ {
				if colRun[y][x] < minSide {
					continue
				}
				if x <= sw/4 {
					continue
				}
				runW := 0
				for xx := x; xx < halfW && colRun[y][xx] >= minSide; xx++ {
					runW++
				}
				if runW < minSide {
					continue
				}
				runH := colRun[y][x]
				ratio := float64(runW) / float64(runH)
				if ratio > 0.7 && ratio < 1.4 && runW*runH > bestArea {
					bestArea = runW * runH
					bestX = x
				}
			}
		}
	}

	if bestArea == 0 {
		return false, 0
	}

	offsetX := bestX * 2
	fmt.Printf("🎯 缺口定位: x=%d, 滑块=%dx%d\n", offsetX, sw, sh)
	return true, offsetX
}

func getTopN(m map[colorKey]int, n int) []colorFreq {
	all := make([]colorFreq, 0, len(m))
	for k, v := range m {
		all = append(all, colorFreq{ck: k, count: v})
	}
	// 简单选择排序取前n个
	for i := 0; i < n && i < len(all); i++ {
		maxIdx := i
		for j := i + 1; j < len(all); j++ {
			if all[j].count > all[maxIdx].count {
				maxIdx = j
			}
		}
		all[i], all[maxIdx] = all[maxIdx], all[i]
	}
	if n > len(all) {
		n = len(all)
	}
	return all[:n]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// decodeB64Image 解码 base64 图片（兼容 data URI 前缀和多种编码）- 保留给其他需要的地方
func decodeB64Image(b64 string) (image.Image, error) {
	if idx := strings.Index(b64, ","); idx != -1 && idx < 100 {
		b64 = b64[idx+1:]
	}
	b64 = strings.TrimSpace(b64)

	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		data, err = base64.RawStdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("base64解码失败: %v (input=%q)", err, b64)
		}
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("图片解码失败(dataLen=%d): %v", len(data), err)
	}
	return img, nil
}
