package api

import (
	"net/http"

	"github.com/Antoinejr/hackathon-backend/internal/domain"
)

type signInRequest struct {
	LagID      string `json:"lag_id"`
	SignInCode string `json:"sign_in_code"`
}

type logoutResponse struct {
	OK bool `json:"ok"`
}

// signInHandler implements POST /api/auth/sign-in (Section 2).
func (a *Api) signInHandler(w http.ResponseWriter, r *http.Request) {
	now := a.now()
	ipKey := "ip:" + clientIPKey(r)
	if a.SignInLimiter != nil && !a.SignInLimiter.Allow(ipKey, now) {
		writeDomainError(w, domain.ErrRateLimited)
		return
	}

	var req signInRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeDomainError(w, err)
		return
	}

	normalizedCode, err := domain.ValidateSignInInput(req.LagID, req.SignInCode)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	lagKey := "lag:" + req.LagID
	if a.SignInLimiter != nil && !a.SignInLimiter.Allow(lagKey, now) {
		writeDomainError(w, domain.ErrRateLimited)
		return
	}

	rawToken, err := domain.GenerateRandomHex(a.rng(), domain.SecretKeyByteLen)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	onlineKeyHex, offlineKeyHex, err := domain.GenerateDeviceKeyPair(a.rng())
	if err != nil {
		writeDomainError(w, err)
		return
	}

	device, account, err := a.Store.ConsumeSignInCodeAndCreateSession(r.Context(), domain.SignInParams{
		LagID:            req.LagID,
		CodeHash:         domain.HashSHA256Hex(normalizedCode),
		TokenHash:        domain.HashSHA256Hex(rawToken),
		OnlineKeyHex:     onlineKeyHex,
		OfflineKeyHex:    offlineKeyHex,
		SessionExpiresAt: now.Add(a.cfg().SessionTTL),
		Now:              now,
	})
	if err != nil {
		_ = a.Store.RecordAuditEvent(r.Context(), domain.AuditEvent{
			EventType:  "SIGN_IN",
			LagID:      &req.LagID,
			Outcome:    "FAILURE",
			DetailJSON: "{}",
			CreatedAt:  now,
		})
		writeDomainError(w, err)
		return
	}

	resp := domain.SignInResult{
		Token:      rawToken,
		DeviceID:   device.DeviceID,
		OnlineKey:  onlineKeyHex,
		OfflineKey: offlineKeyHex,
		Profile:    account.ToProfile(),
	}
	writeJSON(w, http.StatusOK, resp)
}

// logoutHandler implements POST /api/auth/logout (Section 6).
func (a *Api) logoutHandler(w http.ResponseWriter, r *http.Request) {
	rawToken, ok := extractBearerToken(r)
	if !ok {
		writeDomainError(w, domain.ErrInvalidCredentials)
		return
	}

	var body struct{}
	if err := decodeJSONBody(r, &body); err != nil {
		writeDomainError(w, err)
		return
	}

	tokenHash := domain.HashSHA256Hex(rawToken)
	if err := a.Store.RevokeSessionAndDevice(r.Context(), tokenHash, a.now()); err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, logoutResponse{OK: true})
}
