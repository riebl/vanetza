#ifndef INJECTED_HPP_Q4M8ZT2C
#define INJECTED_HPP_Q4M8ZT2C

#include <memory>
#include <utility>

namespace vanetza
{
namespace di
{

/**
 * Dependency injected into a consumer, either owned by it or borrowed from elsewhere
 */
template<typename T>
class Injected
{
public:
    Injected() = default;
    explicit Injected(std::unique_ptr<T> owned) : m_owned(std::move(owned)), m_object(m_owned.get()) {}
    explicit Injected(T& borrowed) : m_object(&borrowed) {}

    T* get() const noexcept { return m_object; }
    T& operator*() const noexcept { return *m_object; }
    T* operator->() const noexcept { return m_object; }
    explicit operator bool() const noexcept { return m_object != nullptr; }

private:
    std::unique_ptr<T> m_owned;
    T* m_object = nullptr;
};

} // namespace di
} // namespace vanetza

#endif /* INJECTED_HPP_Q4M8ZT2C */
