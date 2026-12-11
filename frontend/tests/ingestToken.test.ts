import { describe, expect, it } from 'vitest'
import { ingestTokenView } from '@/utils/ingestToken'

describe('ingestTokenView', () => {
  it('file delivery, signed in: offers ingest.token and keeps the script download', () => {
    const view = ingestTokenView({ token_required: true, token_delivery: 'file', token: 'abc' })
    expect(view.state).toBe('signed-in')
    expect(view.downloadToken).toBe('abc')
    expect(view.blockScriptDownload).toBe(false)
    expect(view.text).toContain('-IngestTokenFile')
  })

  it('file delivery, signed out: asks to sign in and keeps the script download', () => {
    const view = ingestTokenView({ token_required: true, token_delivery: 'file', token: '' })
    expect(view.state).toBe('signed-out')
    expect(view.text).toBe('This collector requires an ingest token: sign in to download ingest.token')
    expect(view.downloadToken).toBe('')
    expect(view.blockScriptDownload).toBe(false)
  })

  it('embedded delivery, signed in: the script carries the token', () => {
    const view = ingestTokenView({ token_required: true, token_delivery: 'embedded', token: 'abc' })
    expect(view.text).toBe('Included in the generated script. Delete the script after use.')
    expect(view.downloadToken).toBe('')
    expect(view.blockScriptDownload).toBe(false)
  })

  it('embedded delivery, signed out: the script download is blocked', () => {
    const view = ingestTokenView({ token_required: true, token_delivery: 'embedded' })
    expect(view.text).toBe('Sign in to include the ingest token')
    expect(view.blockScriptDownload).toBe(true)
  })

  it('treats a missing delivery (older collector) as embedded', () => {
    expect(ingestTokenView({ token_required: true }).blockScriptDownload).toBe(true)
  })

  it('says when no token is required', () => {
    const view = ingestTokenView({ token_required: false, token_delivery: 'file' })
    expect(view.state).toBe('not-required')
    expect(view.text).toBe('No ingest token required')
    expect(view.blockScriptDownload).toBe(false)
  })
})
