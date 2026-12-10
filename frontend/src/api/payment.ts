/*
 * payment-api workload (apps/payment/server.go). POST /api/pay makes the
 * workload obtain a credential (normal IAM first, recovery epoch second) and
 * write to ledger-service. The ledger's status code is passed through, so a
 * 403 here is a real authorization decision and is returned as data.
 */
import { config } from './config'
import { request } from './client'
import type { PaymentResult } from './types'

export const payment = {
  configured: () => Boolean(config.paymentUrl),
  pay: () =>
    request<PaymentResult>(config.paymentUrl, '/api/pay', {
      method: 'POST',
      timeoutMs: 12000,
      acceptStatus: [401, 403],
    }),
}
