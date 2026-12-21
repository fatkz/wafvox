package imagecheck

import "image"

func orient(img image.Image, orientation int) image.Image {
	if orientation < 2 || orientation > 8 {
		return img
	}
	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	target := image.Rect(0, 0, w, h)
	if orientation >= 5 {
		target = image.Rect(0, 0, h, w)
	}
	locate := func(x, y int) (int, int) {
		switch orientation {
		case 2:
			x = w - 1 - x
		case 3:
			x, y = w-1-x, h-1-y
		case 4:
			y = h - 1 - y
		case 5:
			x, y = y, x
		case 6:
			x, y = y, h-1-x
		case 7:
			x, y = w-1-y, h-1-x
		default:
			x, y = w-1-y, x
		}
		return bounds.Min.X + x, bounds.Min.Y + y
	}
	switch src := img.(type) {
	case *image.Gray:
		dst := image.NewGray(target)
		for y := 0; y < target.Max.Y; y++ {
			for x := 0; x < target.Max.X; x++ {
				sx, sy := locate(x, y)
				dst.Pix[y*dst.Stride+x] = src.Pix[src.PixOffset(sx, sy)]
			}
		}
		return dst
	case *image.YCbCr:
		dst := image.NewYCbCr(target, image.YCbCrSubsampleRatio444)
		for y := 0; y < target.Max.Y; y++ {
			for x := 0; x < target.Max.X; x++ {
				sx, sy := locate(x, y)
				at, chroma := src.YOffset(sx, sy), src.COffset(sx, sy)
				dst.Y[y*dst.YStride+x] = src.Y[at]
				dst.Cb[y*dst.CStride+x] = src.Cb[chroma]
				dst.Cr[y*dst.CStride+x] = src.Cr[chroma]
			}
		}
		return dst
	}
	dst := image.NewRGBA(target)
	for y := 0; y < target.Max.Y; y++ {
		for x := 0; x < target.Max.X; x++ {
			sx, sy := locate(x, y)
			dst.Set(x, y, img.At(sx, sy))
		}
	}
	return dst
}
