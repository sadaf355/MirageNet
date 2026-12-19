import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'

test.describe('MirageNet E2E', () => {
  test('full demo, incident, sensors canary CRUD, alert verdict, eval lab, and accessibility', async ({ page }) => {
    await page.goto('/')

    // Wait for either welcome splash, login gate, or console to finish lazy-loading
    const enterBtn = page.getByRole('button', { name: /enter security console/i })
    const signInBtn = page.getByRole('button', { name: /sign in/i })
    const runDemoBtn = page.getByRole('button', { name: /run simulation/i })
    await expect(enterBtn.or(signInBtn).or(runDemoBtn)).toBeVisible({ timeout: 20_000 })

    // Dismiss welcome splash if shown
    if (await enterBtn.isVisible()) {
      await enterBtn.click()
      await expect(signInBtn.or(runDemoBtn)).toBeVisible({ timeout: 20_000 })
    }

    // Sign in if login gate is active
    if (await signInBtn.isVisible()) {
      const demoBtn = page.getByRole('button', { name: /demo/i })
      if (await demoBtn.isVisible().catch(() => false)) {
        await demoBtn.click()
      } else {
        await page.getByLabel(/username/i).fill('demo')
        await page.getByLabel(/password/i).fill(process.env.DEMO_PASSWORD || 'demo')
        await signInBtn.click()
      }
    }

    // Run full demo and wait for Evaluation Lab to render
    await runDemoBtn.click()
    await expect(page.getByRole('heading', { name: /evaluation lab/i })).toBeVisible({ timeout: 30_000 })

    // Check Live Alerts & submit false positive verdict
    await page.getByRole('button', { name: /live alerts/i }).first().click()
    const fpBtn = page.getByRole('button', { name: /false positive/i }).first()
    if (await fpBtn.isVisible().catch(() => false)) {
      await fpBtn.click()
    }

    // Check Incidents & assert attack graph and timeline render
    await page.getByRole('button', { name: /incidents/i }).first().click()
    await expect(page.locator('svg, canvas').first()).toBeVisible()

    // Sensors: create then deactivate a canary
    await page.getByRole('button', { name: /sensors/i }).first().click()
    await page.getByLabel('Label').fill('e2e-canary')
    await page.getByRole('button', { name: /create canary/i }).click()
    await expect(page.getByText('e2e-canary')).toBeVisible()
    await page.getByRole('button', { name: 'Deactivate e2e-canary' }).click()
    await expect(page.getByText('e2e-canary')).toBeHidden()

    // Accessibility check on Sensors page
    const axe = await new AxeBuilder({ page }).analyze()
    expect(axe.violations.filter((v) => v.impact === 'critical')).toEqual([])

    // 390px mobile viewport: no horizontal page overflow
    await page.setViewportSize({ width: 390, height: 844 })
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)
    expect(overflow).toBe(false)
  })
})
