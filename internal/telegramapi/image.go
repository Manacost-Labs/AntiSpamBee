package telegramapi

import "strings"

// ImageAttachment contains Telegram photos and images sent as documents.
type ImageAttachment struct {
	Contact *struct {
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
	} `json:"contact"`
	Video     *ExtraMedia `json:"video"`
	VideoNote *ExtraMedia `json:"video_note"`
	Animation *ExtraMedia `json:"animation"`
	Audio     *ExtraMedia `json:"audio"`
	Voice     *ExtraMedia `json:"voice"`
	Sticker   *ExtraMedia `json:"sticker"`
	Photo     []struct {
		FileID   string `json:"file_id"`
		UniqueID string `json:"file_unique_id"`
		FileSize int64  `json:"file_size"`
		Width    int64  `json:"width"`
		Height   int64  `json:"height"`
	} `json:"photo"`
	Document *struct {
		FileName string `json:"file_name"`
		FileID   string `json:"file_id"`
		UniqueID string `json:"file_unique_id"`
		FileSize int64  `json:"file_size"`
		MIMEType string `json:"mime_type"`
	} `json:"document"`
}

// StableImageID identifies the published media independently of the bot's download ID.
func (attachment *ImageAttachment) StableImageID() string {
	if attachment == nil {
		return ""
	}
	for _, media := range []*ExtraMedia{
		attachment.Sticker, attachment.Video, attachment.VideoNote,
		attachment.Animation, attachment.Voice, attachment.Audio,
	} {
		if media != nil && media.UniqueID != "" {
			return "media:" + media.UniqueID
		}
	}
	if best := attachment.BestImageFileID(0); best != "" {
		for _, photo := range attachment.Photo {
			if photo.FileID == best {
				return photo.UniqueID
			}
		}
		if attachment.Document != nil {
			return attachment.Document.UniqueID
		}
	}
	if doc := attachment.Document; doc != nil && doc.UniqueID != "" {
		return "media:" + doc.UniqueID
	}
	return ""
}

// BestImageFileID chooses the largest eligible Telegram thumbnail. Downloads
// still enforce the size limit because the declared file size is optional.
func (attachment *ImageAttachment) BestImageFileID(maxBytes int64) string {
	if attachment == nil {
		return ""
	}
	var id string
	var pixels, size int64
	for _, photo := range attachment.Photo {
		if photo.FileID == "" || (maxBytes > 0 && photo.FileSize > maxBytes) {
			continue
		}
		area := photo.Width * photo.Height
		if id == "" || area > pixels || (area == pixels && photo.FileSize >= size) {
			id, pixels, size = photo.FileID, area, photo.FileSize
		}
	}
	if id != "" {
		return id
	}
	// Telegram also represents animations as documents for compatibility.
	// Keep them out of the photo classifier and use local sampling only.
	if kind, _ := attachment.LocalMedia(); kind != "" {
		return ""
	}
	if file := attachment.Document; file != nil && strings.HasPrefix(strings.ToLower(file.MIMEType), "image/") &&
		(maxBytes == 0 || file.FileSize <= maxBytes) {
		return file.FileID
	}
	return ""
}

// ExtraMedia is a Telegram attachment with a bounded local extraction path.
type ExtraMedia struct {
	UniqueID  string `json:"file_unique_id"`
	FileID    string `json:"file_id"`
	Animated  bool   `json:"is_animated"`
	Video     bool   `json:"is_video"`
	Thumbnail *struct {
		FileID string `json:"file_id"`
	} `json:"thumbnail"`
}

func (a *ImageAttachment) LocalMedia() (kind, id string) {
	if a == nil {
		return "", ""
	}
	for _, v := range []*ExtraMedia{a.Video, a.VideoNote, a.Animation} {
		if v != nil {
			return "video", v.FileID
		}
	}
	for _, v := range []*ExtraMedia{a.Voice, a.Audio} {
		if v != nil {
			return "audio", v.FileID
		}
	}
	if v := a.Sticker; v != nil {
		if v.Video {
			return "video", v.FileID
		}
		if v.Animated {
			if v.Thumbnail == nil {
				return "", ""
			}
			return "sticker", v.Thumbnail.FileID
		}
		return "sticker", v.FileID
	}
	if doc := a.Document; doc != nil {
		mime := strings.ToLower(doc.MIMEType)
		switch {
		case mime == "application/pdf":
			return "pdf", doc.FileID
		case mime == "image/gif" || strings.HasPrefix(mime, "video/"):
			return "video", doc.FileID
		case strings.HasPrefix(mime, "audio/"):
			return "audio", doc.FileID
		}
	}
	return "", ""
}
