const typeSelect = document.getElementById("transaction-type");
const categorySelect = document.getElementById("category-select");
const dateInput = document.querySelector('input[name="date"]');

// Показуємо категорії відповідно до типу операції
function updateCategories() {
    const selectedType = typeSelect.value;
    let firstAvailable = null;

    Array.from(categorySelect.options).forEach(option => {
        const available = option.dataset.type === selectedType;

        option.disabled = !available;
        option.hidden = !available;

        if (available && firstAvailable === null) {
            firstAvailable = option;
        }
    });

    if (firstAvailable) {
        categorySelect.value = firstAvailable.value;
    }
}

typeSelect.addEventListener("change", updateCategories);

// Встановлюємо сьогоднішню дату за замовчуванням
const today = new Date();
const localDate = new Date(
    today.getTime() - today.getTimezoneOffset() * 60000
).toISOString().split("T")[0];

if (dateInput && !dateInput.value) {
    dateInput.value = localDate;
}

updateCategories();

async function loadAnalytics() {
    try {
        const periodSelect = document.getElementById("analytics-period");
        const period = periodSelect ? periodSelect.value : "all";

        const response = await fetch(
            `/api/analytics?period=${encodeURIComponent(period)}`
        );

        if (!response.ok) {
            throw new Error("Не вдалося отримати статистику");
        }

        const data = await response.json();

        const monthlyCanvas = document.getElementById("monthlyChart");
        const categoryCanvas = document.getElementById("categoryChart");

        if (!monthlyCanvas || !categoryCanvas) {
            return;
        }

        // Видаляємо попередні екземпляри графіків
        Chart.getChart(monthlyCanvas)?.destroy();
        Chart.getChart(categoryCanvas)?.destroy();

        // Графік доходів та витрат
        new Chart(monthlyCanvas, {
            type: "bar",
            data: {
                labels: data.monthly.map(item => item.month),
                datasets: [
                    {
                        label: "Доходи",
                        data: data.monthly.map(item => item.income),
                        backgroundColor: "#22c55e"
                    },
                    {
                        label: "Витрати",
                        data: data.monthly.map(item => item.expenses),
                        backgroundColor: "#ef4444"
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });

        // Графік витрат за категоріями
        new Chart(categoryCanvas, {
            type: "doughnut",
            data: {
                labels: data.categories.map(item => item.name),
                datasets: [{
                    data: data.categories.map(item => item.total),
                    backgroundColor: [
                        "#3b82f6",
                        "#22c55e",
                        "#f59e0b",
                        "#ef4444",
                        "#a855f7",
                        "#06b6d4"
                    ]
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });

    } catch (error) {
        console.error("Помилка аналітики:", error);
    }
}

const analyticsPeriod = document.getElementById("analytics-period");

if (analyticsPeriod) {
    analyticsPeriod.addEventListener("change", loadAnalytics);
    loadAnalytics();
}
